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
using System.Buffers.Text;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AppControlManager.CustomUIElements;
using AppControlManager.ViewModels;
using HardenSystemSecurity.Pages.Extras;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Foundation;
using Windows.Graphics.DirectX;
using Windows.Graphics.Imaging;
using Windows.Media;
using Windows.Media.Core;
using Windows.Media.Playback;
using Windows.Storage;
using Windows.Storage.FileProperties;
using Windows.Storage.Streams;
using Windows.System;
using Windows.UI;
using WinRT;

namespace HardenSystemSecurity.ViewModels;

/// <summary>
/// ViewModel of the Silos section of the Secure Vault page.
/// It lives for the lifetime of the app, so unlocked silos, their content and running operations survive navigating away from the page.
/// The silos are locked and their keys are cleared when the app closes.
/// </summary>
internal sealed partial class SecureVaultSilosVM : ViewModelBase, IDisposable
{
	private const char SavedSiloPathsSeparator = '|';
	private const long BytesPerMegabyte = 1024L * 1024L;
	private const long BytesPerGigabyte = 1024L * 1024L * 1024L;

	internal readonly InfoBarSettings MainInfoBar = new();

	// Every silo the user created or opened. Locked silos only show their name and size.
	internal readonly ObservableCollection<SiloItem> Silos = [];

	// The folders and files of the current folder of the opened silo.
	internal ReadOnlyCollection<SiloEntryItem> Entries { get; private set => SP(ref field, value); } = [];

	// The silo name followed by the folders of the current path.
	internal ReadOnlyCollection<string> BreadcrumbItems { get; private set => SP(ref field, value); } = [];

	// The Windows Security passkey prompt that belongs to the Silos section. It is separate from the one of the Tokens section.
	private readonly PasskeyCeremonyTracker passkeyCeremony = new();

	private readonly List<SiloEntryItem> selectedEntries = [];
	private Action? cancelRunningOperation;
	private PasskeyManagementDialog? activePasskeyDialog;
	private SiloItem? activePasskeyDialogSilo;
	private bool isDisposed;

	// True while the create dialog or an unlock prompt, and the work that follows it, are running.
	// Pressing Enter closes the dialog while the key is still being routed, and the key then reaches the button or tile
	// that gets the focus back, which would open the same dialog again. Ignoring those requests prevents that.
	private bool isSiloDialogActive;

	internal SecureVaultSilosVM()
	{
		LoadSavedSilos();
		Silos.CollectionChanged += (sender, args) => OnPropertyChanged(nameof(EmptySilosPlaceholderVisibility));

		// Decrypted copies left behind by a drag to File Explorer during an earlier run of the app, for example after a crash.
		_ = Task.Run(DeleteDragOutFolder);
	}

	#region Section selection

	/// <summary>
	/// The selected section of the page's selector bar. 0 is Tokens and 1 is Silos.
	/// It is kept here so the page shows the last used section when the user navigates back to it.
	/// </summary>
	internal int SelectedSectionIndex { get; set => SP(ref field, value); }

	#endregion

	#region View transitions

	/// <summary>
	/// Raised right before the content of a silo replaces the list of silos, while the tile of the silo is still on screen,
	/// so the page can prepare the connected animation from that tile.
	/// </summary>
	internal event Action<SiloItem>? BrowserOpening;

	/// <summary>
	/// Raised right before the list of silos replaces the content of a silo, while that content is still on screen.
	/// </summary>
	internal event Action<SiloItem>? BrowserClosing;

	// The two views are loaded and unloaded with x:Load instead of being collapsed, so the built-in entrance transition
	// of each view plays every time it appears.
	internal bool IsSilosViewLoaded => OpenedSilo is null;
	internal bool IsBrowserViewLoaded => OpenedSilo is not null;

	#endregion

	#region Bindable state

	/// <summary>
	/// The unlocked silo whose content is displayed, or null when the list of silos is displayed.
	/// </summary>
	internal SiloItem? OpenedSilo
	{
		get; private set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(IsSilosViewLoaded));
				OnPropertyChanged(nameof(IsBrowserViewLoaded));
				OnPropertyChanged(nameof(OpenedSiloName));
			}
		}
	}

	internal string OpenedSiloName => OpenedSilo?.Name ?? string.Empty;

	/// <summary>
	/// Path of the displayed folder inside the opened silo. Empty is the root of the silo.
	/// </summary>
	internal string CurrentFolderPath { get; private set; } = string.Empty;

	internal string SearchText
	{
		get; set
		{
			if (SP(ref field, value) && OpenedSilo is not null)
				RefreshEntries();
		}
	} = string.Empty;

	internal bool IsOperationInProgress
	{
		get; private set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(AreElementsEnabled));
				OnPropertyChanged(nameof(ProgressVisibility));
			}
		}
	}

	internal bool IsPasskeyOperationInProgress
	{
		get; private set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(AreElementsEnabled));
				activePasskeyDialog?.UpdateInteractivity();
			}
		}
	}

	internal bool AreElementsEnabled => !IsOperationInProgress && !IsPasskeyOperationInProgress;

	internal Visibility ProgressVisibility => IsOperationInProgress ? Visibility.Visible : Visibility.Collapsed;
	internal string ProgressText { get; private set => SP(ref field, value); } = string.Empty;
	internal double ProgressValue { get; private set => SP(ref field, value); }
	internal bool IsProgressIndeterminate { get; private set => SP(ref field, value); }
	internal bool IsCancelEnabled { get; private set => SP(ref field, value); }

	internal Visibility EmptySilosPlaceholderVisibility => Silos.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
	internal Visibility EmptyFolderPlaceholderVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;
	internal string OpenedSiloSummaryText { get; private set => SP(ref field, value); } = string.Empty;

	internal bool HasSelectedEntries { get; private set => SP(ref field, value); }
	internal bool HasSingleSelectedEntry { get; private set => SP(ref field, value); }
	internal bool CanOpenSelectedEntry { get; private set => SP(ref field, value); }
	internal bool CanOpenSelectedEntryAsText { get; private set => SP(ref field, value); }
	internal bool CanNavigateUp { get; private set => SP(ref field, value); }

	#endregion

	#region Content layout

	/// <summary>
	/// Whether the content of the opened silo is shown as a grid with large thumbnails instead of a list. The choice is persisted.
	/// </summary>
	internal bool IsGridLayout => Atlas.Settings.SecureVaultSiloGridLayout;

	internal bool IsListLayout => !Atlas.Settings.SecureVaultSiloGridLayout;

	internal Visibility ListLayoutVisibility => IsGridLayout ? Visibility.Collapsed : Visibility.Visible;

	internal Visibility GridLayoutVisibility => IsGridLayout ? Visibility.Visible : Visibility.Collapsed;

	/// <summary>
	/// Switches between the list and the grid. The selection belongs to the control that is hidden, so it is cleared.
	/// </summary>
	internal void SetGridLayout(bool useGrid)
	{
		Atlas.Settings.SecureVaultSiloGridLayout = useGrid;

		// Both buttons are refreshed even when the setting did not change, because a toggle button unchecks itself when it is clicked again.
		OnPropertyChanged(nameof(IsGridLayout));
		OnPropertyChanged(nameof(IsListLayout));
		OnPropertyChanged(nameof(ListLayoutVisibility));
		OnPropertyChanged(nameof(GridLayoutVisibility));
		UpdateSelectedEntries([]);
	}

	#endregion

	#region Sorting

	// How the content of the opened silo is sorted, for as long as the app runs.

	internal bool IsSortedByName => !IsSortedByDate;

	internal bool IsSortedByDate { get; private set; }

	internal bool IsSortAscending => !IsSortDescending;

	internal bool IsSortDescending { get; private set; }

	internal void SortByName_Click() => SetSort(byDate: false, descending: IsSortDescending);

	internal void SortByDate_Click() => SetSort(byDate: true, descending: IsSortDescending);

	internal void SortAscending_Click() => SetSort(byDate: IsSortedByDate, descending: false);

	internal void SortDescending_Click() => SetSort(byDate: IsSortedByDate, descending: true);

	/// <summary>
	/// Sorts the content by name or by date modified, in ascending or descending order.
	/// </summary>
	private void SetSort(bool byDate, bool descending)
	{
		IsSortedByDate = byDate;
		IsSortDescending = descending;
		OnPropertyChanged(nameof(IsSortedByName));
		OnPropertyChanged(nameof(IsSortedByDate));
		OnPropertyChanged(nameof(IsSortAscending));
		OnPropertyChanged(nameof(IsSortDescending));
		if (OpenedSilo is not null)
			RefreshEntries();
	}

	#endregion

	#region Saved silos

	private void LoadSavedSilos()
	{
		HashSet<string> seenPaths = new(StringComparer.OrdinalIgnoreCase);
		foreach (string savedPath in Atlas.Settings.SecureVaultSiloPaths.Split(SavedSiloPathsSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
		{
			if (Path.IsPathFullyQualified(savedPath) && seenPaths.Add(savedPath))
				Silos.Add(new SiloItem(savedPath));
		}
	}

	private void SaveSiloList()
	{
		StringBuilder pathsBuilder = new();
		foreach (SiloItem silo in Silos)
		{
			if (pathsBuilder.Length > 0)
				_ = pathsBuilder.Append(SavedSiloPathsSeparator);
			_ = pathsBuilder.Append(silo.FilePath);
		}
		Atlas.Settings.SecureVaultSiloPaths = pathsBuilder.ToString();
	}

	private SiloItem? FindSilo(string filePath)
	{
		foreach (SiloItem silo in Silos)
		{
			if (string.Equals(silo.FilePath, filePath, StringComparison.OrdinalIgnoreCase))
				return silo;
		}
		return null;
	}

	#endregion

	#region Operation runner

	/// <summary>
	/// Runs one long operation at a time, with a progress bar and an optional Cancel button.
	/// Returns true when the operation completed.
	/// </summary>
	private async Task<bool> RunOperationAsync(string progressText, bool isCancellable, bool isIndeterminate, Func<CancellationToken, Task> operation)
	{
		if (IsOperationInProgress || isDisposed)
			return false;

		using CancellationTokenSource cancellationTokenSource = new();
		cancelRunningOperation = cancellationTokenSource.Cancel;
		ProgressText = progressText;
		ProgressValue = 0D;
		IsProgressIndeterminate = isIndeterminate;
		IsCancelEnabled = isCancellable;
		IsOperationInProgress = true;
		try
		{
			await operation(cancellationTokenSource.Token);
			return true;
		}
		catch (Exception ex) when (IsCancellationException(ex))
		{
			MainInfoBar.WriteWarning("The operation was cancelled. Nothing was changed in the silo.");
			return false;
		}
		catch (SiloInsufficientSpaceException ex)
		{
			MainInfoBar.WriteWarning(string.Concat("The silo does not have enough free space. ", HomeVM.FormatDataSize(ex.MissingBytes), " more is needed. Nothing was changed in the silo."));
			return false;
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
			return false;
		}
		finally
		{
			cancelRunningOperation = null;
			IsOperationInProgress = false;
			IsCancelEnabled = false;
		}
	}

	/// <summary>
	/// Creates a progress reporter that converts the processed bytes into the percentage of the progress bar.
	/// It is created on the UI thread, so its reports are delivered on the UI thread.
	/// </summary>
	private Progress<long> CreateByteProgress(long totalBytes)
	{
		long processedBytes = 0L;
		return new Progress<long>(bytes =>
		{
			processedBytes += bytes;
			ProgressValue = totalBytes <= 0L ? 100D : Math.Clamp(processedBytes * 100D / totalBytes, 0D, 100D);
		});
	}

	internal void CancelOperation_Click() => cancelRunningOperation?.Invoke();

	/// <summary>
	/// Runs <paramref name="function"/> on the UI thread and returns its result to a caller that may be on any thread.
	/// </summary>
	private static Task<T> RunOnUIThreadAsync<T>(Func<Task<T>> function)
	{
		if (Atlas.AppDispatcher.HasThreadAccess)
			return function();

		TaskCompletionSource<T> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
		if (!Atlas.AppDispatcher.TryEnqueue(async () =>
		{
			try
			{
				completion.SetResult(await function());
			}
			catch (Exception ex)
			{
				completion.SetException(ex);
			}
		}))
		{
			completion.SetException(new InvalidOperationException("The UI thread is not available."));
		}

		return completion.Task;
	}

	#endregion

	#region Formatting

	private static Style? GetAppStyle(string key) => SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, key);

	#endregion

	#region Create and open silos

	/// <summary>
	/// Creates the size box and the unit selector used by the create and the resize dialogs.
	/// </summary>
	private static (Grid SizeGrid, NumberBox SizeNumberBox, ComboBox UnitComboBox) CreateSizeInput(string header, double value, bool useGigabytes)
	{
		NumberBox sizeNumberBox = new()
		{
			Header = header,
			Minimum = 1D,
			Maximum = 102400D,
			Value = value,
			SmallChange = 1D,
			LargeChange = 10D,
			SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline,
			ValidationMode = NumberBoxValidationMode.InvalidInputOverwritten,
			MinWidth = 180D
		};
		ComboBox unitComboBox = new()
		{
			Header = "Unit",
			ItemsSource = new List<string> { "MB", "GB" },
			SelectedIndex = useGigabytes ? 1 : 0,
			VerticalAlignment = VerticalAlignment.Bottom
		};
		Grid sizeGrid = new()
		{
			ColumnSpacing = 8D
		};
		sizeGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1D, GridUnitType.Star) });
		sizeGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
		Grid.SetColumn(sizeNumberBox, 0);
		Grid.SetColumn(unitComboBox, 1);
		sizeGrid.Children.Add(sizeNumberBox);
		sizeGrid.Children.Add(unitComboBox);
		sizeNumberBox.PreviewKeyDown += CommitTypedNumberOnEnter;
		return (sizeGrid, sizeNumberBox, unitComboBox);
	}

	/// <summary>
	/// A NumberBox only commits typed text to its Value when it loses focus, but the dialog runs its default button on Enter first.
	/// This tunneling handler runs before the dialog sees the key and commits the text of the inner TextBox.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(NumberBox))]
	[DynamicWindowsRuntimeCast(typeof(TextBox))]
	private static void CommitTypedNumberOnEnter(object sender, KeyRoutedEventArgs args)
	{
		if (args.Key == VirtualKey.Enter && sender is NumberBox numberBox && args.OriginalSource is TextBox inputBox &&
			double.TryParse(inputBox.Text, NumberStyles.Float, CultureInfo.CurrentCulture, out double typedValue))
			numberBox.Value = Math.Clamp(typedValue, numberBox.Minimum, numberBox.Maximum);
	}

	/// <summary>
	/// Shows the dialog that creates a new silo. The user picks the name, the size, the location and the password.
	/// </summary>
	internal async void CreateSilo_Click()
	{
		if (!AreElementsEnabled || isSiloDialogActive)
			return;

		isSiloDialogActive = true;
		try
		{
			TextBox nameTextBox = new()
			{
				Header = "Silo name",
				PlaceholderText = "For example: Top Secret Documents",
				MaxLength = 200
			};
			(Grid sizeGrid, NumberBox sizeNumberBox, ComboBox unitComboBox) = CreateSizeInput("Size", 1D, useGigabytes: true);

			TextBlock sizeHintTextBlock = new()
			{
				Text = "Between 2 MB and 100 GB. The full size is reserved on the disk right away. You can make the silo larger or smaller later.",
				TextWrapping = TextWrapping.WrapWholeWords,
				Style = GetAppStyle("CaptionTextBlockStyle")
			};

			string? selectedLocation = null;
			TextBlock locationTextBlock = new()
			{
				Text = "No location selected",
				TextWrapping = TextWrapping.Wrap,
				VerticalAlignment = VerticalAlignment.Center
			};
			Button chooseLocationButton = new()
			{
				Content = SecureVaultDialogs.CreateIconTextContent("\uE8B7", "Choose location")
			};
			Grid locationGrid = new()
			{
				ColumnSpacing = 8D
			};
			locationGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
			locationGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1D, GridUnitType.Star) });
			Grid.SetColumn(chooseLocationButton, 0);
			Grid.SetColumn(locationTextBlock, 1);
			locationGrid.Children.Add(chooseLocationButton);
			locationGrid.Children.Add(locationTextBlock);
			chooseLocationButton.Click += (sender, args) =>
			{
				string? folder = FileDialogHelper.ShowDirectoryPickerDialog();
				if (string.IsNullOrEmpty(folder))
					return;
				selectedLocation = folder;
				locationTextBlock.Text = folder;
			};

			TextBlock passwordStrengthTextBlock = new()
			{
				Text = SecureVaultPasswordPolicy.GetDefaultPasswordStrengthText(),
				TextWrapping = TextWrapping.WrapWholeWords,
				Style = GetAppStyle("CaptionTextBlockStyle")
			};
			ProgressBar passwordStrengthBar = new()
			{
				Minimum = 0D,
				Maximum = SecureVaultPasswordPolicy.PasswordStrengthMaximumScore,
				Value = 0D,
				Foreground = new SolidColorBrush(SecureVaultPasswordPolicy.PasswordStrengthNeutralColor)
			};
			PasswordBox passwordBox = new()
			{
				Header = "Silo password",
				PasswordRevealMode = PasswordRevealMode.Peek
			};
			PasswordBox confirmPasswordBox = new()
			{
				Header = "Confirm silo password",
				PasswordRevealMode = PasswordRevealMode.Peek
			};
			passwordBox.PasswordChanged += (sender, args) => SecureVaultPasswordPolicy.UpdatePasswordStrengthPresentation(passwordStrengthBar, passwordStrengthTextBlock, passwordBox.Password.AsSpan());

			InfoBar validationInfoBar = new()
			{
				IsOpen = false,
				IsClosable = true,
				Severity = InfoBarSeverity.Warning
			};

			StackPanel contentPanel = new()
			{
				Width = 460D,
				Spacing = 10D
			};
			contentPanel.Children.Add(validationInfoBar);
			contentPanel.Children.Add(nameTextBox);
			contentPanel.Children.Add(sizeGrid);
			contentPanel.Children.Add(sizeHintTextBlock);
			contentPanel.Children.Add(locationGrid);
			contentPanel.Children.Add(passwordStrengthTextBlock);
			contentPanel.Children.Add(passwordStrengthBar);
			contentPanel.Children.Add(passwordBox);
			contentPanel.Children.Add(confirmPasswordBox);

			using ContentDialogV2 createDialog = new()
			{
				Title = "Create a new silo",
				Content = new ScrollViewer { Content = contentPanel },
				PrimaryButtonText = "Create",
				CloseButtonText = Atlas.GetStr("Cancel"),
				DefaultButton = ContentDialogButton.Primary
			};

			string? siloPath = null;
			long siloSize = 0L;
			byte[]? passwordBytes = null;

			void ShowValidationMessage(string message)
			{
				validationInfoBar.Message = message;
				validationInfoBar.IsOpen = true;
			}

			createDialog.PrimaryButtonClick += (sender, args) =>
			{
				// Keep the dialog open until every value is valid.
				args.Cancel = true;
				string name = nameTextBox.Text.Trim();
				if (!SiloContainer.IsValidName(string.Concat(name, SiloContainer.FileExtension)) || name.Length == 0)
				{
					ShowValidationMessage("Enter a valid silo name. It becomes the file name, so it can't contain characters such as \\ / : * ? \" < > |.");
					return;
				}

				if (!TryGetRequestedSize(sizeNumberBox.Value, unitComboBox.SelectedIndex, out long requestedSize, out string? sizeMessage))
				{
					ShowValidationMessage(sizeMessage);
					return;
				}

				if (selectedLocation is null || !Directory.Exists(selectedLocation))
				{
					ShowValidationMessage("Choose the folder where the silo file will be saved.");
					return;
				}

				string candidatePath = Path.Join(selectedLocation, string.Concat(name, SiloContainer.FileExtension));
				if (Path.Exists(candidatePath))
				{
					ShowValidationMessage("A file with this name already exists in the selected location. Choose another name or location.");
					return;
				}

				if (!HasEnoughDiskSpace(selectedLocation, requestedSize, out string? diskSpaceMessage))
				{
					ShowValidationMessage(diskSpaceMessage);
					return;
				}

				if (!SecureVaultPasswordPolicy.TryValidatePasswordPair(passwordBox.Password.AsSpan(), confirmPasswordBox.Password.AsSpan(), ShowValidationMessage, "silo"))
					return;

				passwordBytes = SecureVaultCryptography.EncodePasswordToPinnedUtf8(passwordBox.Password.AsSpan());
				passwordBox.Password = string.Empty;
				confirmPasswordBox.Password = string.Empty;
				siloPath = candidatePath;
				siloSize = requestedSize;
				args.Cancel = false;
			};
			createDialog.Opened += (sender, args) => _ = nameTextBox.Focus(FocusState.Programmatic);

			ContentDialogResult result = await createDialog.ShowAsync();
			// CA1508 is a false positive here: the analyzer assumes "siloPath" and "passwordBytes" are still null because it doesn't see that
			// the PrimaryButtonClick handler assigns them while the dialog is shown.
#pragma warning disable CA1508
			if (result != ContentDialogResult.Primary || siloPath is null || passwordBytes is null)
			{
				if (passwordBytes is not null)
					CryptographicOperations.ZeroMemory(passwordBytes);
				return;
			}
#pragma warning restore CA1508

			byte[] createPasswordBytes = passwordBytes;
			string createPath = siloPath;
			long createSize = siloSize;
			SiloContainer? createdContainer = null;
			try
			{
				_ = await RunOperationAsync("Creating the silo...", isCancellable: false, isIndeterminate: true, async cancellationToken =>
					createdContainer = await Task.Run(() => SiloContainer.CreateAsync(createPath, createSize, createPasswordBytes, cancellationToken), cancellationToken));
			}
			finally
			{
				CryptographicOperations.ZeroMemory(createPasswordBytes);
			}

			if (createdContainer is null)
				return;

			SiloItem silo = new(createdContainer.FilePath);
			silo.Attach(createdContainer);
			Silos.Add(silo);
			SaveSiloList();
			BrowseSilo(silo);
			MainInfoBar.WriteSuccess(string.Concat("Created the silo \"", silo.Name, "\" (", HomeVM.FormatDataSize(createdContainer.FileLength), "). It is unlocked and ready for files."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			isSiloDialogActive = false;
		}
	}

	private static bool TryGetRequestedSize(double value, int unitIndex, out long sizeInBytes, [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out string? message)
	{
		sizeInBytes = 0L;
		if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0D)
		{
			message = "Enter the size of the silo.";
			return false;
		}

		double bytes = Math.Floor(value * (unitIndex == 0 ? BytesPerMegabyte : BytesPerGigabyte));
		if (bytes < SiloContainer.MinimumSiloSizeInBytes || bytes > SiloContainer.MaximumSiloSizeInBytes)
		{
			message = "The size of a silo must be between 2 MB and 100 GB.";
			return false;
		}

		sizeInBytes = (long)bytes;
		message = null;
		return true;
	}

	private static bool HasEnoughDiskSpace(string folder, long requiredBytes, [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out string? message)
	{
		message = null;
		try
		{
			string? root = Path.GetPathRoot(folder);
			if (string.IsNullOrEmpty(root) || root.StartsWith(@"\\", StringComparison.OrdinalIgnoreCase))
				return true;

			DriveInfo drive = new(root);
			if (drive.AvailableFreeSpace >= requiredBytes)
				return true;

			message = string.Concat("The drive has only ", HomeVM.FormatDataSize(drive.AvailableFreeSpace), " of free space, but ", HomeVM.FormatDataSize(requiredBytes), " is needed.");
			return false;
		}
		catch (Exception ex)
		{
			// When the free space can't be determined, the file system reports the problem itself while the silo is written.
			Logger.Write(ex);
			return true;
		}
	}

	/// <summary>
	/// Adds an existing silo file to the list.
	/// </summary>
	internal async void OpenExistingSilo_Click()
	{
		if (!AreElementsEnabled)
			return;

		try
		{
			string? selectedFile = FileDialogHelper.ShowFilePickerDialog(SiloContainer.FilePickerFilter);
			if (!string.IsNullOrEmpty(selectedFile))
				await OpenSiloFromFileAsync(selectedFile);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Adds a silo file to the list when it is not in it yet, and opens it.
	/// Used by "Open existing silo" and when a silo file is opened from File Explorer.
	/// </summary>
	internal async Task OpenSiloFromFileAsync(string filePath)
	{
		try
		{
			string fullPath = Path.GetFullPath(filePath);
			SiloItem? silo = FindSilo(fullPath);
			if (silo is null)
			{
				// Make sure the file is a silo before it is added to the list.
				_ = await Task.Run(() => SiloContainer.ReadHeaderInfo(fullPath));
				silo = new SiloItem(fullPath);
				Silos.Add(silo);
				SaveSiloList();
			}

			if (!AreElementsEnabled || isSiloDialogActive)
			{
				MainInfoBar.WriteInfo(string.Concat("The silo \"", silo.Name, "\" is in the list. Open it once the current operation has finished."));
				return;
			}

			await OpenSiloAsync(silo);
		}
		catch (InvalidDataException ex)
		{
			MainInfoBar.WriteWarning(ex.Message);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	#endregion

	#region Unlock, open and lock

	/// <summary>
	/// Clicking a silo opens it, after unlocking it when it is locked.
	/// </summary>
	internal async void SiloItemClick(object sender, ItemClickEventArgs e)
	{
		if (e.ClickedItem is SiloItem silo)
			await OpenSiloAsync(silo);
	}

	private async Task OpenSiloAsync(SiloItem silo)
	{
		if (!AreElementsEnabled || isSiloDialogActive)
			return;

		if (silo.IsUnlocked)
		{
			BrowseSilo(silo);
			return;
		}

		silo.Refresh();
		if (silo.IsMissing)
		{
			MainInfoBar.WriteWarning(string.Concat("The silo file '", silo.FilePath, "' was not found. It may have been moved, renamed or deleted, or its drive is disconnected."));
			return;
		}

		isSiloDialogActive = true;
		try
		{
			// Covers the prompt and the unlock that follows it, which only returns once the silo is open or the unlock failed.
			await ShowUnlockDialogAsync(silo);
		}
		finally
		{
			isSiloDialogActive = false;
		}
	}

	private async Task ShowUnlockDialogAsync(SiloItem silo)
	{
		int passkeyCount = 0;
		try
		{
			passkeyCount = (await Task.Run(() => SiloContainer.ReadHeaderInfo(silo.FilePath))).GetPasskeyRecords().Count;
		}
		catch (InvalidDataException ex)
		{
			MainInfoBar.WriteWarning(ex.Message);
			return;
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
			return;
		}

		PasswordBox passwordBox = new()
		{
			Header = "Silo password",
			PasswordRevealMode = PasswordRevealMode.Peek
		};
		CheckBox openAsDriveCheckBox = new()
		{
			Content = "Open as drive after unlocking"
		};
		StackPanel contentPanel = new()
		{
			Width = 380D,
			Spacing = 10D
		};
		contentPanel.Children.Add(new TextBlock
		{
			Text = passkeyCount > 0
				? "Enter the password of the silo, or use one of its passkeys."
				: "Enter the password of the silo.",
			TextWrapping = TextWrapping.WrapWholeWords
		});
		contentPanel.Children.Add(passwordBox);
		contentPanel.Children.Add(openAsDriveCheckBox);

		using ContentDialogV2 unlockDialog = new()
		{
			Title = string.Concat("Unlock \"", silo.Name, "\""),
			Content = contentPanel,
			PrimaryButtonText = "Unlock",
			SecondaryButtonText = passkeyCount > 0 ? "Unlock with passkey" : string.Empty,
			CloseButtonText = Atlas.GetStr("Cancel"),
			DefaultButton = ContentDialogButton.Primary
		};

		bool unlockWithPasswordRequested = false;
		passwordBox.KeyDown += (sender, args) => _ = SecureVaultDialogs.TryHandleEnterKey(args, () =>
		{
			unlockWithPasswordRequested = true;
			unlockDialog.Hide();
		});
		unlockDialog.Opened += (sender, args) => _ = passwordBox.Focus(FocusState.Programmatic);

		ContentDialogResult result = await unlockDialog.ShowAsync();
		string password = passwordBox.Password;
		passwordBox.Password = string.Empty;
		bool unlocked;
		if (result == ContentDialogResult.Primary || unlockWithPasswordRequested)
			unlocked = await UnlockWithPasswordAsync(silo, password);
		else if (result == ContentDialogResult.Secondary)
			unlocked = await UnlockWithPasskeyAsync(silo);
		else
			return;

		// The silo is shown only after the unlock has returned: the passkey unlock keeps the silos view disabled until then, and opening the silo
		// as a drive can wait for the administrator approval of the drive setup.
		if (unlocked)
			await ShowUnlockedSiloAsync(silo, openAsDriveCheckBox.IsChecked == true);
	}

	/// <summary>
	/// Unlocks the silo with its password. Returns true when the silo is unlocked, by this unlock or by another one that finished first.
	/// </summary>
	private async Task<bool> UnlockWithPasswordAsync(SiloItem silo, string password)
	{
		if (password.Length == 0)
		{
			MainInfoBar.WriteWarning("Enter the silo password first.");
			return false;
		}

		// The password wins over a passkey prompt that is still waiting for the user.
		passkeyCeremony.Cancel();

		byte[] passwordBytes = SecureVaultCryptography.EncodePasswordToPinnedUtf8(password.AsSpan());
		SiloContainer? container = null;
		bool wrongPassword = false;
		try
		{
			string siloPath = silo.FilePath;
			_ = await RunOperationAsync("Unlocking the silo...", isCancellable: false, isIndeterminate: true, async cancellationToken =>
			{
				try
				{
					container = await Task.Run(() => SiloContainer.OpenWithPassword(siloPath, passwordBytes), cancellationToken);
				}
				catch (CryptographicException)
				{
					wrongPassword = true;
				}
			});
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordBytes);
		}

		if (wrongPassword)
		{
			MainInfoBar.WriteWarning(SiloContainer.SiloPasswordUnlockFailureMessage);
			return false;
		}

		if (container is null)
			return false;

		// Another unlock of the same silo finished first, so the new container is not needed.
		if (silo.IsUnlocked)
		{
			container.Dispose();
			return true;
		}

		silo.Attach(container);
		MainInfoBar.WriteSuccess(string.Concat("The silo \"", silo.Name, "\" is unlocked."));
		return true;
	}

	/// <summary>
	/// Unlocks the silo with one of its passkeys. Returns true when the silo is unlocked, by this unlock or by another one that finished first.
	/// </summary>
	private async Task<bool> UnlockWithPasskeyAsync(SiloItem silo)
	{
		if (silo.IsUnlocked || IsPasskeyOperationInProgress)
			return false;

		IsPasskeyOperationInProgress = true;
		try
		{
			string siloPath = silo.FilePath;
			PasskeyUnlockOutcome outcome = await SecureVaultPasskeys.AcquireDataKeyWithPasskeyAsync(
				SiloContainer.SiloPasskeyProfile,
				passkeyCeremony,
				() =>
				{
					SiloHeaderDocument siloHeader = SiloContainer.ReadHeaderInfo(siloPath);
					return new PasskeyStoreSnapshot(siloHeader.SiloId, siloHeader.GetPasskeyRecords());
				},
				() => silo.IsUnlocked || isDisposed,
				message => MainInfoBar.WriteInfo(message));

			if (outcome.WarningMessage is not null)
			{
				MainInfoBar.WriteWarning(outcome.WarningMessage);
				return false;
			}

			if (outcome.GetDataKey() is not byte[] masterKey || outcome.StoreId is not string siloId || outcome.PasskeyRecord is not DecodedPasskeyRecord passkeyRecord)
				return false;

			// OpenWithMasterKey owns the key from here: it clears the key when opening fails, and the silo clears it when it is locked.
			SiloContainer container = await Task.Run(() => SiloContainer.OpenWithMasterKey(siloPath, masterKey, siloId));
			if (silo.IsUnlocked)
			{
				container.Dispose();
				return true;
			}

			silo.Attach(container);
			string passkeyDescription = SecureVaultPasskeys.TryGetPasskeyDescription(new SiloPasskeyHost(this, silo), siloId, passkeyRecord) ?? "a registered passkey";
			MainInfoBar.WriteSuccess(string.Concat("The silo \"", silo.Name, "\" is unlocked with ", passkeyDescription, "."));
			return true;
		}
		catch (CryptographicException)
		{
			MainInfoBar.WriteWarning("This passkey could not unlock the silo. Its silo entry may have been modified, or the silo file is damaged. Unlock the silo with its password instead.");
		}
		catch (InvalidDataException ex)
		{
			MainInfoBar.WriteWarning(ex.Message);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsPasskeyOperationInProgress = false;
		}
		return false;
	}

	/// <summary>
	/// Locks the silo: the master key is cleared, the file is closed and the content is no longer displayed.
	/// The thumbnails decoded from its content and the decrypted copies made for File Explorer are discarded as well.
	/// Returns false when the silo's drive couldn't save its latest changes; the user is told about that whatever <paramref name="writeMessage"/> says.
	/// </summary>
	private bool LockSilo(SiloItem silo, bool writeMessage)
	{
		if (ReferenceEquals(activePasskeyDialogSilo, silo))
			activePasskeyDialog?.Hide();

		// The viewer only shows files of the opened silo.
		if (ReferenceEquals(OpenedSilo, silo))
			SiloFileViewer.Close();

		bool wasUnlocked = silo.IsUnlocked;
		Exception? driveError = silo.Lock();
		if (ReferenceEquals(OpenedSilo, silo))
			CloseBrowser();

		if (wasUnlocked)
		{
			ClearContentThumbnails();
			DeleteDragOutFolder();
		}

		if (driveError is not null)
		{
			MainInfoBar.WriteWarning(string.Concat("The silo \"", silo.Name, "\" is locked, but its drive couldn't save the latest changes to the silo file, so they may be missing when you unlock it again: ", driveError.Message));
			return false;
		}

		if (writeMessage && wasUnlocked)
			MainInfoBar.WriteSuccess(string.Concat("The silo \"", silo.Name, "\" is locked."));
		return true;
	}

	/// <summary>
	/// Locks every unlocked silo.
	/// </summary>
	internal void LockAllSilos_Click()
	{
		if (IsOperationInProgress)
		{
			MainInfoBar.WriteWarning("Wait for the running operation to finish or cancel it before locking the silos.");
			return;
		}

		passkeyCeremony.Cancel();
		int lockedCount = 0;
		List<string> unsaved = [];
		foreach (SiloItem silo in Silos)
		{
			if (!silo.IsUnlocked)
				continue;
			if (!LockSilo(silo, writeMessage: false))
				unsaved.Add(silo.Name);
			lockedCount++;
		}

		// LockSilo already shows the warning of a single silo whose drive couldn't save its latest changes, and a success message would replace it.
		if (unsaved.Count > 1)
			MainInfoBar.WriteWarning(string.Concat("Every silo is locked, but the drives of these silos couldn't save their latest changes to the silo files, so they may be missing when you unlock them again: ",
				string.Join(", ", unsaved), ". The log has each error."));
		else if (unsaved.Count == 0)
			MainInfoBar.WriteSuccess(lockedCount == 0 ? "No silo was unlocked." : string.Concat("Locked ", lockedCount.ToString(CultureInfo.CurrentCulture), lockedCount == 1 ? " silo." : " silos."));
	}

	#endregion

	#region Silo management

	/// <summary>
	/// Resolves the silo a menu item belongs to: the silo of the tile, or the opened silo for the menu of the content view.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private SiloItem? GetSiloFromSender(object sender) => sender is FrameworkElement { Tag: SiloItem silo } ? silo : OpenedSilo;

	private bool TryGetUnlockedSilo(SiloItem? silo, string actionDescription, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SiloContainer? container)
	{
		container = silo?.Container;
		if (container is not null)
			return true;

		MainInfoBar.WriteWarning(string.Concat("Unlock the silo before ", actionDescription, "."));
		return false;
	}

	internal async void SiloMenuOpen_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is SiloItem silo)
			await OpenSiloAsync(silo);
	}

	internal void SiloMenuLock_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo)
			return;

		if (IsOperationInProgress)
		{
			MainInfoBar.WriteWarning("Wait for the running operation to finish or cancel it before locking the silo.");
			return;
		}

		passkeyCeremony.Cancel();
		_ = LockSilo(silo, writeMessage: true);
	}

	internal async void SiloMenuRename_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo || !AreElementsEnabled)
			return;

		try
		{
			string? newName = await ShowTextInputDialogAsync("Rename silo", "New silo name", silo.Name, "Rename");
			if (newName is null || string.Equals(newName, silo.Name, StringComparison.Ordinal))
				return;

			if (!SiloContainer.IsValidName(string.Concat(newName, SiloContainer.FileExtension)))
			{
				MainInfoBar.WriteWarning("Enter a valid silo name. It becomes the file name, so it can't contain characters such as \\ / : * ? \" < > |.");
				return;
			}

			string newPath = Path.Join(Path.GetDirectoryName(silo.FilePath), string.Concat(newName, SiloContainer.FileExtension));
			bool isCaseOnlyChange = string.Equals(newPath, silo.FilePath, StringComparison.OrdinalIgnoreCase);
			if (!isCaseOnlyChange && Path.Exists(newPath))
			{
				MainInfoBar.WriteWarning("A file with this name already exists next to the silo.");
				return;
			}

			string oldName = silo.Name;
			if (silo.Container is SiloContainer container)
			{
				try
				{
					container.MoveTo(newPath);
				}
				catch
				{
					// The silo file could not be reopened after the rename attempt, so the silo is locked.
					if (!container.IsAvailable)
						_ = LockSilo(silo, writeMessage: false);
					throw;
				}
				silo.UpdatePath(container.FilePath);
			}
			else
			{
				File.Move(silo.FilePath, newPath);
				silo.UpdatePath(newPath);
			}

			SaveSiloList();
			OnPropertyChanged(nameof(OpenedSiloName));
			RefreshBreadcrumb();
			MainInfoBar.WriteSuccess(string.Concat("Renamed the silo \"", oldName, "\" to \"", silo.Name, "\"."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal async void SiloMenuResize_Click(object sender, RoutedEventArgs e)
	{
		SiloItem? silo = GetSiloFromSender(sender);
		if (!AreElementsEnabled || !TryGetUnlockedSilo(silo, "resizing it", out SiloContainer? container) || silo is null)
			return;

		try
		{
			long currentLength = container.FileLength;
			long minimumLength = container.GetMinimumFileLength();
			bool useGigabytes = currentLength >= BytesPerGigabyte;
			(Grid sizeGrid, NumberBox sizeNumberBox, ComboBox unitComboBox) = CreateSizeInput(
				"New size",
				Math.Round(currentLength / (double)(useGigabytes ? BytesPerGigabyte : BytesPerMegabyte), 2),
				useGigabytes);

			InfoBar validationInfoBar = new()
			{
				IsOpen = false,
				IsClosable = true,
				Severity = InfoBarSeverity.Warning
			};
			StackPanel contentPanel = new()
			{
				Width = 420D,
				Spacing = 10D
			};
			contentPanel.Children.Add(validationInfoBar);
			contentPanel.Children.Add(new TextBlock
			{
				Text = string.Concat("Current size: ", HomeVM.FormatDataSize(currentLength), ". With its current content, the silo can be made as small as ", HomeVM.FormatDataSize(minimumLength), ". The maximum is 100 GB."),
				TextWrapping = TextWrapping.WrapWholeWords
			});
			contentPanel.Children.Add(sizeGrid);

			using ContentDialogV2 resizeDialog = new()
			{
				Title = string.Concat("Resize \"", silo.Name, "\""),
				Content = contentPanel,
				PrimaryButtonText = "Resize",
				CloseButtonText = Atlas.GetStr("Cancel"),
				DefaultButton = ContentDialogButton.Primary
			};

			long newLength = 0L;
			resizeDialog.PrimaryButtonClick += (dialog, args) =>
			{
				args.Cancel = true;
				if (!TryGetRequestedSize(sizeNumberBox.Value, unitComboBox.SelectedIndex, out long requestedLength, out string? sizeMessage))
				{
					validationInfoBar.Message = sizeMessage;
					validationInfoBar.IsOpen = true;
					return;
				}

				long alignedLength = SiloContainer.AlignSiloLength(requestedLength);
				if (alignedLength < minimumLength)
				{
					validationInfoBar.Message = string.Concat("The silo can't be smaller than ", HomeVM.FormatDataSize(minimumLength), " with its current content. Remove some files first to make it smaller.");
					validationInfoBar.IsOpen = true;
					return;
				}

				if (alignedLength > currentLength && !HasEnoughDiskSpace(Path.GetDirectoryName(silo.FilePath) ?? string.Empty, alignedLength - currentLength, out string? diskSpaceMessage))
				{
					validationInfoBar.Message = diskSpaceMessage;
					validationInfoBar.IsOpen = true;
					return;
				}

				newLength = alignedLength;
				args.Cancel = false;
			};

			// CA1508 is a false positive here: the analyzer assumes "newLength" is still 0 because it doesn't see that
			// the PrimaryButtonClick handler assigns it while the dialog is shown.
#pragma warning disable CA1508
			if (await resizeDialog.ShowAsync() != ContentDialogResult.Primary || newLength == 0L || newLength == currentLength)
				return;
#pragma warning restore CA1508

			bool isShrinking = newLength < currentLength;
			Progress<long> progress = CreateByteProgress(isShrinking ? Math.Max(1L, container.UsedBlocks * (long)SiloContainer.BlockPayloadSizeInBytes) : 0L);
			bool completed = await RunOperationAsync(isShrinking ? "Shrinking the silo..." : "Growing the silo...", isCancellable: isShrinking, isIndeterminate: !isShrinking, cancellationToken =>
				Task.Run(() => container.ResizeAsync(newLength, progress, cancellationToken), cancellationToken));
			silo.RefreshStatistics();
			RefreshOpenedSiloSummary();
			if (completed)
				MainInfoBar.WriteSuccess(string.Concat("The silo \"", silo.Name, "\" is now ", HomeVM.FormatDataSize(container.FileLength), "."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal async void SiloMenuChangePassword_Click(object sender, RoutedEventArgs e)
	{
		SiloItem? silo = GetSiloFromSender(sender);
		if (!AreElementsEnabled || !TryGetUnlockedSilo(silo, "changing its password", out SiloContainer? container))
			return;

		try
		{
			await SecureVaultDialogs.ShowChangePasswordDialogAsync(
				new PasswordChangeDialogTexts(
					title: "Change silo password",
					newPasswordHeader: "New silo password",
					newPasswordPlaceholder: "Enter the new password for this silo",
					confirmPasswordHeader: "Confirm new silo password",
					subjectName: "silo"),
				GetAppStyle("CaptionTextBlockStyle"),
				MainInfoBar,
				passwordBytes =>
				{
					container.ChangePassword(passwordBytes);
					int passkeyCount = container.GetPasskeyRecords().Count;
					return passkeyCount > 0
						? string.Concat("Changed the silo password. Registered passkeys still unlock the silo (", passkeyCount.ToString(CultureInfo.InvariantCulture), "). Review them in Manage passkeys and remove any you don't recognize.")
						: "Changed the silo password.";
				});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal async void SiloMenuManagePasskeys_Click(object sender, RoutedEventArgs e)
	{
		SiloItem? silo = GetSiloFromSender(sender);
		if (!AreElementsEnabled || !TryGetUnlockedSilo(silo, "managing its passkeys", out SiloContainer? container) || silo is null)
			return;

		if (activePasskeyDialog is not null)
			return;

		PasskeyManagementDialog dialog = new(new SiloPasskeyHost(this, silo), GetAppStyle("SubtitleTextBlockStyle"));
		activePasskeyDialog = dialog;
		activePasskeyDialogSilo = silo;
		try
		{
			await dialog.ShowAsync(container.SiloId, MainInfoBar);
		}
		finally
		{
			activePasskeyDialog = null;
			activePasskeyDialogSilo = null;
		}
	}

	internal async void SiloMenuShowInExplorer_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo)
			return;

		try
		{
			string? folder = Path.GetDirectoryName(silo.FilePath);
			if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
			{
				MainInfoBar.WriteWarning(string.Concat("The folder of the silo '", silo.FilePath, "' is not available."));
				return;
			}

			FolderLauncherOptions launcherOptions = new();
			if (File.Exists(silo.FilePath))
				launcherOptions.ItemsToSelect.Add(await StorageFile.GetFileFromPathAsync(silo.FilePath));

			if (!await Launcher.LaunchFolderPathAsync(folder, launcherOptions))
				MainInfoBar.WriteWarning(string.Concat("File Explorer could not open the folder: ", folder));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal void SiloMenuRemoveFromList_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo)
			return;

		if (IsOperationInProgress)
		{
			MainInfoBar.WriteWarning("Wait for the running operation to finish or cancel it first.");
			return;
		}

		bool saved = LockSilo(silo, writeMessage: false);
		_ = Silos.Remove(silo);
		SaveSiloList();

		// When the drive couldn't save its latest changes, LockSilo's warning stays: a success message would replace it.
		if (saved)
			MainInfoBar.WriteSuccess(string.Concat("Removed \"", silo.Name, "\" from the list. The silo file was not deleted: ", silo.FilePath));
	}

	internal void SiloMenuDelete_Click(object sender, RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo)
			return;

		if (IsOperationInProgress)
		{
			MainInfoBar.WriteWarning("Wait for the running operation to finish or cancel it first.");
			return;
		}

		SecureVaultDialogs.ShowDestructiveHoldConfirmationDialog(
			titleText: "Delete silo",
			warningText: string.Concat("This permanently deletes the silo file \"", silo.Name, "\" and every file stored in it. Keep holding the circular button for five seconds to confirm."),
			holdDurationMilliseconds: SecureVaultDialogs.LongVaultHoldDurationMilliseconds,
			confirmedAction: () => DeleteSiloAfterHoldConfirmation(silo),
			titleStyle: GetAppStyle("SubtitleTextBlockStyle"));
	}

	private void DeleteSiloAfterHoldConfirmation(SiloItem silo)
	{
		try
		{
			if (IsOperationInProgress)
			{
				MainInfoBar.WriteWarning("Wait for the running operation to finish or cancel it first.");
				return;
			}

			int passkeyCount = 0;
			try
			{
				passkeyCount = silo.Container?.GetPasskeyRecords().Count ?? SiloContainer.ReadHeaderInfo(silo.FilePath).GetPasskeyRecords().Count;
			}
			catch (Exception ex)
			{
				// Only used to mention the passkeys in the message.
				Logger.Write(ex);
			}

			// The silo file is deleted next, so changes its drive couldn't save don't matter here.
			_ = LockSilo(silo, writeMessage: false);
			if (File.Exists(silo.FilePath))
				File.Delete(silo.FilePath);
			_ = Silos.Remove(silo);
			SaveSiloList();
			MainInfoBar.WriteSuccess(passkeyCount > 0
				? string.Concat("Deleted the silo \"", silo.Name, "\". Its passkeys still exist in your passkey providers under ", SiloContainer.SiloPasskeyProfile.RelyingPartyId, ", where you can delete them.")
				: string.Concat("Deleted the silo \"", silo.Name, "\"."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Shows a dialog with one text box and returns the trimmed text, or null when the dialog was cancelled.
	/// When <paramref name="splitExtension"/> is true, the extension is edited in a second text box so it isn't changed by accident, and the returned text joins both boxes.
	/// </summary>
	private static async Task<string?> ShowTextInputDialogAsync(string title, string header, string initialText, string primaryButtonText, bool splitExtension = false)
	{
		// Like File Explorer, a name that is only an extension, such as .gitignore, or has a space after its last period has no extension.
		string extension = splitExtension ? Path.GetExtension(initialText) : string.Empty;
		if (extension.Length == initialText.Length || extension.Contains(' '))
			extension = string.Empty;

		TextBox inputTextBox = new()
		{
			Header = header,
			Text = initialText[..^extension.Length],
			Width = splitExtension ? 240D : 360D
		};

		TextBox? extensionTextBox = null;
		UIElement dialogContent = inputTextBox;
		if (splitExtension)
		{
			extensionTextBox = new()
			{
				Header = "Extension",
				Text = extension.TrimStart('.'),
				Width = 112D
			};
			StackPanel namePanel = new()
			{
				Orientation = Orientation.Horizontal,
				Spacing = 8D
			};
			namePanel.Children.Add(inputTextBox);
			namePanel.Children.Add(extensionTextBox);
			dialogContent = namePanel;
		}

		using ContentDialogV2 inputDialog = new()
		{
			Title = title,
			Content = dialogContent,
			PrimaryButtonText = primaryButtonText,
			CloseButtonText = Atlas.GetStr("Cancel"),
			DefaultButton = ContentDialogButton.Primary
		};

		bool submittedWithEnter = false;
		void SubmitWithEnter(KeyRoutedEventArgs args) => _ = SecureVaultDialogs.TryHandleEnterKey(args, () =>
		{
			submittedWithEnter = true;
			inputDialog.Hide();
		});
		inputTextBox.KeyDown += (sender, args) => SubmitWithEnter(args);
		extensionTextBox?.KeyDown += (sender, args) => SubmitWithEnter(args);
		inputDialog.Opened += (sender, args) =>
		{
			inputTextBox.SelectAll();
			_ = inputTextBox.Focus(FocusState.Programmatic);
		};

		ContentDialogResult result = await inputDialog.ShowAsync();
		if ((result != ContentDialogResult.Primary && !submittedWithEnter) || string.IsNullOrWhiteSpace(inputTextBox.Text))
			return null;

		// The extension is joined back with a period, and an empty extension box leaves the name without one.
		string newExtension = extensionTextBox?.Text.Trim().TrimStart('.') ?? string.Empty;
		return (newExtension.Length == 0 ? inputTextBox.Text : string.Concat(inputTextBox.Text, ".", newExtension)).Trim();
	}

	#endregion

	#region Browsing the opened silo

	private void BrowseSilo(SiloItem silo)
	{
		// A silo open as a drive is shown in File Explorer instead.
		if (OpenDriveInsteadOfBrowsing(silo))
			return;

		// The tile of the silo is still on screen at this point, which is where the connected animation starts.
		if (OpenedSilo is null)
			BrowserOpening?.Invoke(silo);

		OpenedSilo = silo;
		CurrentFolderPath = string.Empty;
		SearchText = string.Empty;
		RefreshBreadcrumb();
		RefreshEntries();
		RefreshOpenedSiloSummary();
	}

	private void CloseBrowser()
	{
		OpenedSilo = null;
		CurrentFolderPath = string.Empty;
		SearchText = string.Empty;
		// Replace the sources without sending collection resets to the outgoing browser.
		Entries = [];
		BreadcrumbItems = [];
		CanNavigateUp = false;
		UpdateSelectedEntries([]);
		OpenedSiloSummaryText = string.Empty;
		EmptyFolderPlaceholderVisibility = Visibility.Collapsed;
	}

	/// <summary>
	/// Goes back from the content of the opened silo to the list of silos. The silo stays unlocked.
	/// </summary>
	internal void BackToSilos()
	{
		SiloItem? openedSilo = OpenedSilo;
		if (openedSilo is not null)
			BrowserClosing?.Invoke(openedSilo);

		CloseBrowser();
		openedSilo?.RefreshStatistics();
	}

	/// <summary>
	/// Goes to the parent folder inside the opened silo. It does nothing at the root of the silo.
	/// </summary>
	internal void NavigateUp_Click()
	{
		if (CurrentFolderPath.Length == 0)
			return;
		NavigateToFolder(SiloContainer.GetParentPath(CurrentFolderPath));
	}

	/// <summary>
	/// Opens a folder of the displayed list.
	/// </summary>
	internal void OpenFolder(SiloEntryItem entry)
	{
		if (entry.IsFolder)
			NavigateToFolder(entry.FullPath);
	}

	internal void Breadcrumb_ItemClicked(BreadcrumbBar sender, BreadcrumbBarItemClickedEventArgs args)
	{
		// Index 0 is the silo itself, every following item is one more folder of the current path.
		string[] segments = CurrentFolderPath.Length == 0 ? [] : CurrentFolderPath.Split(SiloContainer.PathSeparator);
		int depth = Math.Clamp(args.Index, 0, segments.Length);
		NavigateToFolder(string.Join(SiloContainer.PathSeparator, segments, 0, depth));
	}

	private void NavigateToFolder(string folderPath)
	{
		CurrentFolderPath = folderPath;
		SearchText = string.Empty;
		RefreshBreadcrumb();
		RefreshEntries();
	}

	private void RefreshBreadcrumb()
	{
		SiloItem? silo = OpenedSilo;
		CanNavigateUp = silo is not null && CurrentFolderPath.Length > 0;
		if (silo is null)
		{
			BreadcrumbItems = [];
			return;
		}

		string[] segments = CurrentFolderPath.Length == 0 ? [] : CurrentFolderPath.Split(SiloContainer.PathSeparator);
		List<string> items = new(segments.Length + 1) { silo.Name };
		items.AddRange(segments);
		BreadcrumbItems = new(items);
	}

	/// <summary>
	/// Rebuilds the list of the current folder. Folders come first, then files, both in the order chosen in the sort menu.
	/// </summary>
	private void RefreshEntries()
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null)
		{
			Entries = [];
			EmptyFolderPlaceholderVisibility = Visibility.Collapsed;
			return;
		}

		// The current folder can disappear, for example when it was renamed or removed.
		if (CurrentFolderPath.Length > 0 && !container.Exists(CurrentFolderPath))
		{
			CurrentFolderPath = string.Empty;
			RefreshBreadcrumb();
		}

		List<SiloCatalogEntry> children = container.GetChildren(CurrentFolderPath);
		List<SiloEntryItem> items = new(children.Count);
		foreach (SiloCatalogEntry child in CollectionsMarshal.AsSpan(children))
		{
			if (SearchText.Length == 0 || child.Name.Contains(SearchText, StringComparison.OrdinalIgnoreCase))
				items.Add(new SiloEntryItem(child));
		}

		// Entries with the same date are sorted by name.
		bool byDate = IsSortedByDate;
		int direction = IsSortDescending ? -1 : 1;
		items.Sort((left, right) =>
		{
			if (left.IsFolder != right.IsFolder)
				return left.IsFolder ? -1 : 1;
			int order = byDate ? left.Entry.LastWriteTimeUtcTicks.CompareTo(right.Entry.LastWriteTimeUtcTicks) : 0;
			if (order == 0)
				order = string.Compare(left.Name, right.Name, StringComparison.OrdinalIgnoreCase);
			return order * direction;
		});
		Entries = new(items);
		UpdateSelectedEntries([]);
		EmptyFolderPlaceholderVisibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
	}

	private void RefreshOpenedSiloSummary()
	{
		SiloItem? silo = OpenedSilo;
		SiloContainer? container = silo?.Container;
		if (silo is null || container is null)
		{
			OpenedSiloSummaryText = string.Empty;
			return;
		}

		long freeBytes = (long)container.FreeBlocks * SiloContainer.BlockPayloadSizeInBytes;
		OpenedSiloSummaryText = string.Concat(
			container.FileCount.ToString(CultureInfo.CurrentCulture), container.FileCount == 1 ? " file, " : " files, ",
			container.FolderCount.ToString(CultureInfo.CurrentCulture), container.FolderCount == 1 ? " folder | " : " folders | ",
			HomeVM.FormatDataSize(freeBytes), " free of ", HomeVM.FormatDataSize(container.CapacityInBytes));
	}

	/// <summary>
	/// Receives the selection of the content list from the page.
	/// </summary>
	internal void UpdateSelectedEntries(IList<object> selectedItems)
	{
		selectedEntries.Clear();
		foreach (object selectedItem in selectedItems)
		{
			if (selectedItem is SiloEntryItem entry)
				selectedEntries.Add(entry);
		}
		HasSelectedEntries = selectedEntries.Count > 0;
		HasSingleSelectedEntry = selectedEntries.Count == 1;
		CanOpenSelectedEntry = HasSingleSelectedEntry && SiloFileViewer.CanOpen(selectedEntries[0].Entry);
		CanOpenSelectedEntryAsText = HasSingleSelectedEntry && SiloFileViewer.CanOpenAsText(selectedEntries[0].Entry);
	}

	/// <summary>
	/// Refreshes everything that depends on the content of the opened silo after it changed.
	/// </summary>
	private void AfterContentChanged()
	{
		RefreshEntries();
		RefreshOpenedSiloSummary();
		OpenedSilo?.RefreshStatistics();
	}

	#endregion

	#region Thumbnails

	// Images and SVGs up to this size are decrypted in memory to show a preview of their content.
	// Videos have no limit, because their preview only reads the few parts of them that it needs.
	private const long MaxThumbnailSourceBytes = 50L * 1024L * 1024L;
	private const int MaxCachedContentThumbnails = 512;

	// An Image at least this wide belongs to the grid layout, which asks for a large thumbnail.
	private const double LargeThumbnailMinimumWidth = 64D;
	private const string TypeIconFolderName = "SiloTypeIcons";

	// E_PENDING, which the shell reports while it is still making a thumbnail. Asking for the thumbnail again after a while gets it.
	private const int ThumbnailPendingHResult = unchecked((int)0x8000000A);

	// The delay before a pending thumbnail is asked for again starts at a quarter of a second and doubles up to this one,
	// so a thumbnail is waited for about a minute in total before it is given up on.
	private const int MaxThumbnailRetryDelayMilliseconds = 32_000;

	// Decoding is serialized because every content thumbnail holds its decrypted file in memory while it is decoded.
	private static readonly SemaphoreSlim ContentThumbnailGate = new(1, 1);

	// Videos get their previews one at a time in their own queue, so the previews of images don't wait behind them.
	private static readonly SemaphoreSlim VideoThumbnailGate = new(1, 1);

	// A video that shows no frame within this time, such as a damaged one, gets the icon of its type instead.
	private static readonly TimeSpan VideoThumbnailTimeout = TimeSpan.FromSeconds(5D);

	// The formats that the built-in Windows image decoders read. HEIF and WebP need their codecs from the Microsoft Store,
	// and a file that can't be decoded simply shows the icon of its type instead.
	internal static readonly HashSet<string> DecodableImageExtensions = new(StringComparer.OrdinalIgnoreCase)
	{
		".jpg", ".jpeg", ".jfif", ".png", ".bmp", ".gif", ".tif", ".tiff", ".ico", ".webp", ".heic", ".heif", ".jxr", ".wdp"
	};

	// Previews made from the decrypted content of unlocked silos, and null for the videos that have none. Cleared whenever a silo is locked.
	private readonly Dictionary<string, ImageSource?> contentThumbnails = new(StringComparer.Ordinal);

	// The icon of every file type, which never contains anything from a silo, so it is kept for the lifetime of the app.
	private readonly Dictionary<string, Task<ImageSource?>> typeIcons = new(StringComparer.OrdinalIgnoreCase);

	// Advances whenever the content thumbnails are discarded, so a decode that was still running is never cached afterwards.
	private int thumbnailGeneration;

	/// <summary>
	/// Shows the thumbnail of the entry that the Image displays. Images, SVGs and videos get a preview of their content, everything else gets
	/// the icon of its type, the same way File Explorer does. It never throws, because it runs from Image events.
	/// </summary>
	internal async Task LoadThumbnailAsync(Image image)
	{
		if (image.DataContext is not SiloEntryItem item || OpenedSilo?.Container is not SiloContainer container)
			return;

		bool large = image.Width >= LargeThumbnailMinimumWidth;
		int logicalSize = (int)Math.Ceiling(image.Width);
		try
		{
			ImageSource? source = null;
			if (!item.IsFolder && item.Entry.Length > 0L)
			{
				string extension = Path.GetExtension(item.Name);
				bool isSvg = string.Equals(extension, ".svg", StringComparison.OrdinalIgnoreCase);
				if (item.Entry.Length <= MaxThumbnailSourceBytes && (isSvg || DecodableImageExtensions.Contains(extension)))
					source = await GetContentThumbnailAsync(container, item.Entry, logicalSize, large, isSvg);
				else if (SiloFileViewer.MediaContentTypes.TryGetValue(extension, out string? contentType) && contentType.StartsWith("video/", StringComparison.Ordinal))
					source = await GetVideoThumbnailAsync(image, item, container, contentType, logicalSize, large);
			}

			source ??= await GetTypeIconAsync(item, logicalSize, large);

			// The container of the Image could have been recycled for another entry while the thumbnail was loading.
			if (source is not null && image.IsLoaded && ReferenceEquals(image.DataContext, item))
				image.Source = source;
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// Decrypts an image into memory and decodes a thumbnail of it. Nothing of it is ever written to the disk.
	/// Returns null when the image can't be decoded or the silo was locked meanwhile.
	/// </summary>
	private async Task<ImageSource?> GetContentThumbnailAsync(SiloContainer container, SiloCatalogEntry entry, int logicalSize, bool large, bool isSvg)
	{
		string key = string.Concat(large ? "L|" : "S|", Convert.ToBase64String(entry.ContentId.Span));
		if (contentThumbnails.TryGetValue(key, out ImageSource? cachedThumbnail))
			return cachedThumbnail;

		int generation = thumbnailGeneration;
		await ContentThumbnailGate.WaitAsync();
		byte[]? content = null;
		try
		{
			if (generation != thumbnailGeneration || !ReferenceEquals(OpenedSilo?.Container, container))
				return null;

			// Another Image of the same entry may have finished it while this one was waiting.
			if (contentThumbnails.TryGetValue(key, out cachedThumbnail))
				return cachedThumbnail;

			content = await Task.Run(() => container.ReadFileToMemoryAsync(entry, CancellationToken.None));
			if (generation != thumbnailGeneration)
				return null;

			ImageSource thumbnail;
			using (MemoryStream memoryStream = new(content, 0, (int)entry.Length, writable: false))
			using (IRandomAccessStream stream = memoryStream.AsRandomAccessStream())
			{
				if (isSvg)
				{
					// No size is set, so the SVG is drawn at the size of the Image with its aspect ratio, the same way the viewer draws it.
					SvgImageSource svg = new();
					if (await svg.SetSourceAsync(stream) != SvgImageSourceLoadStatus.Success)
						throw new InvalidDataException("The SVG image could not be loaded.");
					thumbnail = svg;
				}
				else
				{
					// Only the width is set, so the decoder keeps the aspect ratio and decodes at the physical size of the Image.
					BitmapImage bitmap = new()
					{
						DecodePixelType = DecodePixelType.Logical,
						DecodePixelWidth = logicalSize
					};
					await bitmap.SetSourceAsync(stream);
					thumbnail = bitmap;
				}
			}

			if (generation != thumbnailGeneration)
				return null;

			if (contentThumbnails.Count >= MaxCachedContentThumbnails)
				contentThumbnails.Clear();
			contentThumbnails[key] = thumbnail;
			return thumbnail;
		}
		catch (Exception ex)
		{
			// A damaged or unsupported image, or a silo that was locked while it was read, falls back to the icon of its type.
			Logger.Write(ex);
			return null;
		}
		finally
		{
			if (content is not null)
				CryptographicOperations.ZeroMemory(content);
			_ = ContentThumbnailGate.Release();
		}
	}

	/// <summary>
	/// Makes the thumbnail of a video from its frame a tenth of the way in. Only the blocks that the player reads are decrypted, which are the index
	/// of the video and the data around that frame, so a video of many gigabytes takes about as long as a small one. Nothing of it is ever written to the disk.
	/// Returns null when Windows can't decode the video, the Image no longer shows it or the silo was locked meanwhile.
	/// </summary>
	private async Task<ImageSource?> GetVideoThumbnailAsync(Image image, SiloEntryItem item, SiloContainer container, string contentType, int logicalSize, bool large)
	{
		string key = string.Concat(large ? "L|" : "S|", Convert.ToBase64String(item.Entry.ContentId.Span));
		if (contentThumbnails.TryGetValue(key, out ImageSource? cachedThumbnail))
			return cachedThumbnail;

		int generation = thumbnailGeneration;
		await VideoThumbnailGate.WaitAsync();
		try
		{
			// A video that was scrolled away while it waited is skipped, so the ones on the screen don't wait behind it.
			if (generation != thumbnailGeneration || !ReferenceEquals(OpenedSilo?.Container, container) || !image.IsLoaded || !ReferenceEquals(image.DataContext, item))
				return null;

			// Another Image of the same entry may have finished it while this one was waiting.
			if (contentThumbnails.TryGetValue(key, out cachedThumbnail))
				return cachedThumbnail;

			SoftwareBitmapSource? thumbnail = null;
			try
			{
				int pixelSize = (int)Math.Ceiling(logicalSize * (image.XamlRoot?.RasterizationScale ?? 1D));
				thumbnail = await CreateVideoThumbnailAsync(container, item.Entry, contentType, pixelSize);
			}
			catch (Exception ex)
			{
				// Windows has no decoder for the video, or the video is damaged. Reads also fail once the silo is locked, which isn't logged.
				if (generation == thumbnailGeneration)
					Logger.Write(ex);
			}

			// The silo was locked while the thumbnail was made. No Image and no cache has it yet, so it is safe to dispose.
			if (generation != thumbnailGeneration)
			{
				thumbnail?.Dispose();
				return null;
			}

			// A video without a thumbnail is remembered too, so it isn't tried again until the silo is locked.
			if (contentThumbnails.Count >= MaxCachedContentThumbnails)
				contentThumbnails.Clear();
			contentThumbnails[key] = thumbnail;
			return thumbnail;
		}
		finally
		{
			_ = VideoThumbnailGate.Release();
		}
	}

	/// <summary>
	/// Plays a video muted and hidden, from the same stream the viewer plays it from, and copies its first frame, a tenth of the way in.
	/// The GPU shrinks the frame while copying it, so its longer side is the given number of pixels and the aspect ratio of the video is kept.
	/// </summary>
	private static async Task<SoftwareBitmapSource> CreateVideoThumbnailAsync(SiloContainer container, SiloCatalogEntry entry, string contentType, int pixelSize)
	{
		using SiloFileViewer.SiloEntryStream stream = new(container, entry);
		using IRandomAccessStream source = stream.AsRandomAccessStream();
		using MediaSource media = MediaSource.CreateFromStream(source, contentType);
		await media.OpenAsync();

		TaskCompletionSource<VideoFrame> frameSource = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using MediaPlayer player = new()
		{
			IsVideoFrameServerEnabled = true,
			IsMuted = true
		};

		// Keeps the hidden player out of the media controls of Windows.
		player.CommandManager.IsEnabled = false;
		player.VideoFrameAvailable += (sender, args) =>
		{
			if (frameSource.Task.IsCompleted)
				return;

			try
			{
				uint width = sender.PlaybackSession.NaturalVideoWidth;
				uint height = sender.PlaybackSession.NaturalVideoHeight;
				double ratio = pixelSize / (double)Math.Max(Math.Max(width, height), 1U);
				VideoFrame frame = VideoFrame.CreateAsDirect3D11SurfaceBacked(DirectXPixelFormat.B8G8R8A8UIntNormalized, Math.Max((int)(width * ratio), 1), Math.Max((int)(height * ratio), 1));
				sender.CopyFrameToVideoSurface(frame.Direct3DSurface);

				// A frame that arrives after the wait gave up is disposed right away.
				if (!frameSource.TrySetResult(frame))
					frame.Dispose();
			}
			catch (Exception ex)
			{
				_ = frameSource.TrySetException(ex);
			}
		};
		player.MediaFailed += (sender, args) => _ = frameSource.TrySetException(new InvalidDataException(args.ErrorMessage, args.ExtendedErrorCode));

		// The frame a tenth of the way in is past the black frames that many videos start with.
		player.Source = new MediaPlaybackItem(media, (media.Duration ?? TimeSpan.Zero) / 10D);
		player.Play();
		try
		{
			// A damaged video that never shows a frame gets the icon of its type after a while.
			using VideoFrame firstFrame = await frameSource.Task.WaitAsync(VideoThumbnailTimeout);

			// The bitmap must not be disposed. XAML can read its pixels again long after SetBitmapAsync, for example when the list is rebuilt by a search,
			// and reading a disposed bitmap crashes the app inside XAML where it can't be caught.
			// It is released together with the SoftwareBitmapSource once no Image and no cache refers to it anymore.
			SoftwareBitmap bitmap = await SoftwareBitmap.CreateCopyFromSurfaceAsync(firstFrame.Direct3DSurface, BitmapAlphaMode.Ignore);
			SoftwareBitmapSource thumbnail = new();
			await thumbnail.SetBitmapAsync(bitmap);
			return thumbnail;
		}
		finally
		{
			_ = frameSource.TrySetCanceled();
		}
	}

	/// <summary>
	/// Returns the icon of the entry's type. Every type is only resolved once.
	/// </summary>
	private Task<ImageSource?> GetTypeIconAsync(SiloEntryItem item, int logicalSize, bool large)
	{
		string extension = item.IsFolder ? string.Empty : Path.GetExtension(item.Name);
		string key = string.Concat(item.IsFolder ? "D" : "F", large ? "L|" : "S|", extension);
		if (!typeIcons.TryGetValue(key, out Task<ImageSource?>? iconTask))
		{
			iconTask = LoadTypeIconAsync(item.IsFolder, extension, logicalSize, large);
			typeIcons[key] = iconTask;
			_ = iconTask.ContinueWith(static (task, state) =>
			{
				if (task.IsCompletedSuccessfully && task.Result is null && state is ValueTuple<Dictionary<string, Task<ImageSource?>>, string> cacheEntry)
					_ = cacheEntry.Item1.Remove(cacheEntry.Item2);
			}, (typeIcons, key), TaskScheduler.FromCurrentSynchronizationContext());
		}
		return iconTask;
	}

	/// <summary>
	/// The files inside a silo don't exist on the disk, so the shell is asked for the thumbnail of an empty placeholder
	/// with the same extension, exactly the way the TopBar of the Harden System Security app gets the thumbnails of files. The placeholder contains nothing
	/// and is deleted once the icon is loaded, so the shell only ever sees the extension.
	/// </summary>
	private static async Task<ImageSource?> LoadTypeIconAsync(bool isFolder, string extension, int logicalSize, bool large)
	{
		string placeholderRoot = Path.Join(GetTemporaryFolder(TypeIconFolderName), Guid.CreateVersion7().ToString("N"));
		try
		{
			_ = Directory.CreateDirectory(placeholderRoot);
			string placeholderPath = placeholderRoot;
			if (!isFolder)
			{
				placeholderPath = Path.Join(placeholderRoot, string.Concat("placeholder", extension));
				await File.WriteAllBytesAsync(placeholderPath, []);
			}

			// A thumbnail that the shell is still making is pending. The placeholder is kept, and the thumbnail is asked for again after a delay
			// that doubles every time, like the Download Manager VM waits for the thumbnails of its files.
			ThumbnailMode mode = large ? ThumbnailMode.SingleItem : ThumbnailMode.ListView;
			int delayMilliseconds = 250;
			while (true)
			{
				try
				{
					IStorageItemProperties placeholder = isFolder
						? await StorageFolder.GetFolderFromPathAsync(placeholderPath)
						: await StorageFile.GetFileFromPathAsync(placeholderPath);
					using StorageItemThumbnail? thumbnail = await placeholder.GetThumbnailAsync(mode, (uint)logicalSize, ThumbnailOptions.UseCurrentScale);

					// A request that succeeds without a thumbnail means there is none in this mode, so the list icon is asked for instead.
					if (thumbnail is null || thumbnail.Size == 0UL)
					{
						if (mode == ThumbnailMode.ListView)
							return null;
						mode = ThumbnailMode.ListView;
						continue;
					}

					BitmapImage bitmap = new()
					{
						DecodePixelType = DecodePixelType.Logical,
						DecodePixelWidth = logicalSize
					};
					await bitmap.SetSourceAsync(thumbnail);
					return bitmap;
				}
				catch (Exception ex) when (ex.HResult == ThumbnailPendingHResult && delayMilliseconds <= MaxThumbnailRetryDelayMilliseconds)
				{
					// The failed request is finished. A new one is made after the delay.
					await Task.Delay(delayMilliseconds);
					delayMilliseconds *= 2;
				}
			}
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
			return null;
		}
		finally
		{
			try
			{
				Directory.Delete(placeholderRoot, true);
			}
			catch (Exception ex)
			{
				Logger.Write(ex);
			}
		}
	}

	/// <summary>
	/// Discards every preview that was made from the content of a silo.
	/// </summary>
	private void ClearContentThumbnails()
	{
		thumbnailGeneration++;
		contentThumbnails.Clear();
	}

	private static string GetTemporaryFolder(string folderName)
	{
		using Microsoft.Windows.Storage.ApplicationData applicationData = Microsoft.Windows.Storage.ApplicationData.GetDefault();
		return Path.Join(applicationData.TemporaryPath, folderName);
	}

	#endregion

	#region Dragging files out to File Explorer

	private const string DragOutFolderName = "SiloDragOut";

	// Marks the drags that start in the silo view, so dropping them back onto the Silos section does nothing.
	private const string DragOutSourceProperty = "HardenSystemSecurity.SecureVault.SiloDragOut";

	// The entries being dragged inside the opened silo, so they can be dropped on one of its folders. Null when no drag runs.
	private List<SiloCatalogEntry>? draggedEntries;

	/// <summary>
	/// Starts dragging the selected files and folders. The data is only produced once File Explorer asks for it,
	/// which is when the items are dropped: they are decrypted into a private temporary folder of the app, and File Explorer
	/// copies them from there. Windows blocks drag and drop from an elevated app to File Explorer, so the lists only allow
	/// dragging while the app runs unelevated.
	/// </summary>
	internal void SiloEntries_DragItemsStarting(object sender, DragItemsStartingEventArgs e)
	{
		SiloItem? silo = OpenedSilo;
		SiloContainer? container = silo?.Container;
		if (silo is null || container is null || !IsNotElevated || !AreElementsEnabled || e.Items.Count == 0)
		{
			e.Cancel = true;
			return;
		}

		List<SiloCatalogEntry> entries = new(e.Items.Count);
		foreach (object item in e.Items)
		{
			if (item is SiloEntryItem entryItem)
				entries.Add(entryItem.Entry);
		}

		if (entries.Count == 0)
		{
			e.Cancel = true;
			return;
		}

		draggedEntries = entries;
		e.Data.Properties[DragOutSourceProperty] = true;

		// Copy is for File Explorer, Move is for dropping on a folder of the silo.
		e.Data.RequestedOperation = DataPackageOperation.Copy | DataPackageOperation.Move;

		// Every request of the destination shares one extraction.
		Lock extractionLock = new();
		Task<string?>? extraction = null;
		e.Data.SetDataProvider(StandardDataFormats.StorageItems, async request =>
		{
			Task<string?> sharedExtraction;
			lock (extractionLock)
				sharedExtraction = extraction ??= RunOnUIThreadAsync(() => ExtractForDragOutAsync(silo, container, entries));
			await ProvideDragOutDataAsync(request, sharedExtraction, entries);
		});
	}

	internal void SiloEntries_DragItemsCompleted() => draggedEntries = null;

	/// <summary>
	/// Accepts entries of the opened silo dragged over one of its folders. Anything else is left to the Silos section,
	/// which adds files dragged in from File Explorer and refuses entries dropped anywhere else.
	/// </summary>
	internal void SiloFolder_DragOver(object sender, DragEventArgs e)
	{
		if (!TryGetMoveTarget(sender, out SiloEntryItem? folder))
			return;

		e.AcceptedOperation = DataPackageOperation.Move;
		e.DragUIOverride.Caption = string.Concat("Move to ", folder.Name);
		e.Handled = true;
	}

	internal async void SiloFolder_Drop(object sender, DragEventArgs e)
	{
		if (!TryGetMoveTarget(sender, out SiloEntryItem? folder) || draggedEntries is not List<SiloCatalogEntry> entries)
			return;

		e.Handled = true;
		draggedEntries = null;
		await MoveEntriesAsync(entries, folder.FullPath);
	}

	/// <summary>
	/// The folder under the pointer, when the entries being dragged can be moved into it. A folder can't be moved into itself.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private bool TryGetMoveTarget(object sender, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SiloEntryItem? folder)
	{
		folder = null;
		if (sender is not FrameworkElement { DataContext: SiloEntryItem { IsFolder: true } item } || draggedEntries is null || !AreElementsEnabled)
			return false;

		folder = item;

		foreach (SiloCatalogEntry entry in CollectionsMarshal.AsSpan(draggedEntries))
		{
			if (SiloContainer.IsSameOrInside(folder.FullPath, entry.Path))
				return false;
		}
		return true;
	}

	/// <summary>
	/// Hands the decrypted copies to the drop target. The native deferral is completed in every case.
	/// </summary>
	private static async Task ProvideDragOutDataAsync(DataProviderRequest request, Task<string?> extraction, List<SiloCatalogEntry> entries)
	{
		DataProviderDeferral deferral = request.GetDeferral();
		try
		{
			string? folder = await extraction;
			if (folder is null)
				return;

			List<IStorageItem> storageItems = new(entries.Count);
			foreach (SiloCatalogEntry entry in entries)
			{
				string path = Path.Join(folder, entry.Name);
				storageItems.Add(entry.IsFolder
					? await StorageFolder.GetFolderFromPathAsync(path)
					: await StorageFile.GetFileFromPathAsync(path));
			}

			DataPackage data = new();
			data.SetStorageItems(storageItems, readOnly: true);
			request.SetData(await data.GetView().GetDataAsync(StandardDataFormats.StorageItems));
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
		finally
		{
			deferral.Complete();
		}
	}

	/// <summary>
	/// Decrypts the dragged entries, with everything inside the dragged folders, into a new private temporary folder.
	/// Returns that folder, or null when the extraction did not complete.
	/// </summary>
	private async Task<string?> ExtractForDragOutAsync(SiloItem silo, SiloContainer container, List<SiloCatalogEntry> entries)
	{
		// The silo could have been locked between the start of the drag and the drop.
		if (!ReferenceEquals(silo.Container, container))
		{
			MainInfoBar.WriteWarning("The silo was locked before the items were dropped, so nothing was extracted.");
			return null;
		}

		string folder = Path.Join(GetTemporaryFolder(DragOutFolderName), Guid.CreateVersion7().ToString("N"));
		List<SiloExtractRequest> requests = [];
		long totalBytes = 0L;
		int fileCount = 0;
		foreach ((SiloCatalogEntry entry, string relativePath) in GetEntriesToExtract(container, entries))
		{
			requests.Add(new SiloExtractRequest(entry, Path.Join(folder, relativePath), replaceExisting: false));
			if (!entry.IsFolder)
			{
				totalBytes += entry.Length;
				fileCount++;
			}
		}

		Progress<long> progress = CreateByteProgress(totalBytes);
		bool completed = await RunOperationAsync(string.Concat("Decrypting ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file" : " files", " for File Explorer..."), isCancellable: true, isIndeterminate: false, async cancellationToken =>
		{
			_ = Directory.CreateDirectory(folder);
			await Task.Run(() => container.ExtractAsync(requests, progress, cancellationToken), cancellationToken);
		});

		if (completed)
		{
			MainInfoBar.WriteSuccess(string.Concat("Extracted ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file" : " files", " (", HomeVM.FormatDataSize(totalBytes), ") by dragging them out of the silo."));
			return folder;
		}

		try
		{
			if (Directory.Exists(folder))
				Directory.Delete(folder, true);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
		return null;
	}

	/// <summary>
	/// Deletes the decrypted copies that were made for File Explorer. File Explorer has its own copies by then.
	/// </summary>
	private static void DeleteDragOutFolder()
	{
		try
		{
			string folder = GetTemporaryFolder(DragOutFolderName);
			if (Directory.Exists(folder))
				Directory.Delete(folder, true);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	#endregion

	#region Adding files

	internal async void AddFiles_Click()
	{
		if (!CanModifyOpenedSilo())
			return;

		try
		{
			List<string> files = FileDialogHelper.ShowMultipleFilePickerDialog(Atlas.AnyFilePickerFilter);
			if (files.Count > 0)
				await AddSourcesAsync(files, []);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal async void AddFolders_Click()
	{
		if (!CanModifyOpenedSilo())
			return;

		try
		{
			List<string> folders = FileDialogHelper.ShowMultipleDirectoryPickerDialog();
			if (folders.Count > 0)
				await AddSourcesAsync([], folders);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal void SilosSection_DragOver(object sender, DragEventArgs e) =>
		e.AcceptedOperation = OpenedSilo?.IsUnlocked == true && AreElementsEnabled && !e.DataView.Properties.ContainsKey(DragOutSourceProperty)
			? DataPackageOperation.Copy
			: DataPackageOperation.None;

	/// <summary>
	/// Files and folders dropped on the Silos section are added to the current folder of the opened silo.
	/// </summary>
	internal async void SilosSection_Drop(object sender, DragEventArgs e)
	{
		// Items dragged out of the silo view are never added back to a silo.
		if (!e.DataView.Contains(StandardDataFormats.StorageItems) || e.DataView.Properties.ContainsKey(DragOutSourceProperty))
			return;

		List<string> files = [];
		List<string> folders = [];
		DragOperationDeferral deferral = e.GetDeferral();
		try
		{
			IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
			foreach (IStorageItem item in items)
			{
				if (string.IsNullOrEmpty(item.Path))
					continue;

				if (item.IsOfType(StorageItemTypes.Folder))
					folders.Add(item.Path);
				else
					files.Add(item.Path);
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
			return;
		}
		finally
		{
			deferral.Complete();
		}

		if (!CanModifyOpenedSilo())
			return;

		if (files.Count > 0 || folders.Count > 0)
			await AddSourcesAsync(files, folders);
	}

	private bool CanModifyOpenedSilo()
	{
		if (OpenedSilo?.Container is null)
		{
			MainInfoBar.WriteWarning("Open a silo first. Files are added to the folder of the silo that is open.");
			return false;
		}
		return AreElementsEnabled;
	}

	/// <summary>
	/// Adds files and folders to the current folder of the opened silo.
	/// Conflicts are resolved with the user first, and the free space is checked before anything is written.
	/// </summary>
	private async Task AddSourcesAsync(List<string> files, List<string> folders)
	{
		SiloItem? silo = OpenedSilo;
		SiloContainer? container = silo?.Container;
		if (silo is null || container is null)
			return;

		string targetFolder = CurrentFolderPath;

		// Enumerating large folder trees can take a while, so it runs off the UI thread and can be cancelled.
		SiloSourceScan? scan = null;
		if (!await RunOperationAsync("Looking for files...", isCancellable: true, isIndeterminate: true, async cancellationToken =>
			scan = await Task.Run(() => SiloSourceScan.Create(files, folders, cancellationToken), cancellationToken)) || scan is null)
			return;

		if (scan.Items.Count == 0)
		{
			MainInfoBar.WriteWarning("There was nothing to add.");
			return;
		}

		// Resolve the conflicts with the user, one by one unless the user applies the choice to all of them.
		List<SiloAddRequest> requests = new(scan.Items.Count);
		HashSet<string> plannedPaths = new(StringComparer.OrdinalIgnoreCase);
		List<string> skippedFolderPaths = [];
		List<string> addedSourceFiles = [];
		ConflictChoice? choiceForAll = null;
		long totalBytes = 0L;
		int fileCount = 0;
		int pathBytes = 0;
		int skippedCount = 0;
		foreach (SiloSourceItem item in scan.Items)
		{
			string targetPath = SiloContainer.CombinePath(targetFolder, item.RelativePath);
			if (IsInsideAny(targetPath, skippedFolderPaths))
			{
				skippedCount++;
				continue;
			}

			bool existsInSilo = container.TryGetEntry(targetPath, out SiloCatalogEntry? existingEntry);
			if (item.IsFolder)
			{
				// Folders merge with existing folders. A file with the folder's name blocks the folder and everything inside it.
				if (existsInSilo && existingEntry is { IsFolder: false })
				{
					skippedFolderPaths.Add(targetPath);
					skippedCount++;
					continue;
				}
				if (plannedPaths.Add(targetPath))
				{
					requests.Add(new SiloAddRequest(null, targetPath, isFolder: true, replaceExisting: false));
					pathBytes += Encoding.UTF8.GetByteCount(targetPath);
				}
				continue;
			}

			bool existsInPlan = plannedPaths.Contains(targetPath);
			bool replaceExisting = false;
			if (existsInSilo || existsInPlan)
			{
				// Only a file that is already in the silo can be replaced. Folders and files of the same batch are kept side by side instead.
				bool canReplace = existsInSilo && existingEntry is { IsFolder: false } && !existsInPlan;
				ConflictChoice choice;
				if (choiceForAll is ConflictChoice rememberedChoice)
				{
					choice = rememberedChoice;
				}
				else
				{
					(choice, bool applyToAll) = await AskConflictChoiceAsync(string.Concat("\"", targetPath, "\" already exists in the silo."), canReplace);
					if (applyToAll)
						choiceForAll = choice;
				}

				if (choice == ConflictChoice.Skip)
				{
					skippedCount++;
					continue;
				}

				if (choice == ConflictChoice.Replace && canReplace)
					replaceExisting = true;
				else
					targetPath = GetUniqueSiloPath(container, plannedPaths, targetPath);
			}

			_ = plannedPaths.Add(targetPath);
			requests.Add(new SiloAddRequest(item.SourcePath, targetPath, isFolder: false, replaceExisting));
			addedSourceFiles.Add(item.SourcePath!);
			totalBytes += item.Length;
			fileCount++;
			pathBytes += Encoding.UTF8.GetByteCount(targetPath);
		}

		if (requests.Count == 0)
		{
			MainInfoBar.WriteInfo("Nothing was added because every item was skipped.");
			return;
		}

		// Check the space before anything is written, so a silo that is too small never ends up with only part of the files.
		long missingBytes = container.GetMissingBytes(totalBytes, fileCount, requests.Count, pathBytes);
		if (missingBytes > 0L)
		{
			MainInfoBar.WriteWarning(string.Concat("The silo does not have enough free space for these files. ", HomeVM.FormatDataSize(missingBytes), " more is needed. Nothing was added. You can make the silo larger with Resize."));
			return;
		}

		Progress<long> progress = CreateByteProgress(totalBytes);
		bool completed = await RunOperationAsync(string.Concat("Adding ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file" : " files", " to the silo..."), isCancellable: true, isIndeterminate: false, cancellationToken =>
			Task.Run(() => container.AddAsync(requests, progress, cancellationToken), cancellationToken));
		AfterContentChanged();
		if (!completed)
			return;

		string message = string.Concat("Added ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file" : " files", " (", HomeVM.FormatDataSize(totalBytes), ") to the silo.",
			skippedCount > 0 ? string.Concat(" Skipped ", skippedCount.ToString(CultureInfo.CurrentCulture), ".") : string.Empty,
			scan.UnreadableCount > 0 ? string.Concat(" ", scan.UnreadableCount.ToString(CultureInfo.CurrentCulture), " items could not be read and were not added.") : string.Empty);

		if (Atlas.Settings.SecureVaultSiloDeleteOriginalFiles)
		{
			int notDeletedCount = await Task.Run(() => DeleteOriginals(addedSourceFiles, scan.RootFolders));
			message = notDeletedCount == 0
				? string.Concat(message, " The original files were deleted.")
				: string.Concat(message, " ", notDeletedCount.ToString(CultureInfo.CurrentCulture), " original files could not be deleted.");
		}

		MainInfoBar.WriteSuccess(message);
	}

	private static bool IsInsideAny(string path, List<string> folderPaths)
	{
		foreach (string folderPath in CollectionsMarshal.AsSpan(folderPaths))
		{
			if (SiloContainer.IsSameOrInside(path, folderPath))
				return true;
		}
		return false;
	}

	/// <summary>
	/// Returns a path such as "Report (2).pdf" that exists neither in the silo nor in the planned items.
	/// </summary>
	private static string GetUniqueSiloPath(SiloContainer container, HashSet<string> plannedPaths, string path)
	{
		string parentPath = SiloContainer.GetParentPath(path);
		string name = SiloContainer.GetName(path);
		string nameWithoutExtension = Path.GetFileNameWithoutExtension(name);
		string extension = Path.GetExtension(name);
		for (int number = 2; ; number++)
		{
			string candidate = SiloContainer.CombinePath(parentPath, string.Concat(nameWithoutExtension, " (", number.ToString(CultureInfo.InvariantCulture), ")", extension));
			if (!container.Exists(candidate) && !plannedPaths.Contains(candidate))
				return candidate;
		}
	}

	/// <summary>
	/// Deletes the original files after they were added successfully, and then the dropped or selected folders that became empty.
	/// Returns the number of files that could not be deleted.
	/// </summary>
	private static int DeleteOriginals(List<string> sourceFiles, List<string> rootFolders)
	{
		int notDeletedCount = 0;
		foreach (string sourceFile in CollectionsMarshal.AsSpan(sourceFiles))
		{
			try
			{
				File.Delete(sourceFile);
			}
			catch (Exception ex)
			{
				notDeletedCount++;
				Logger.Write(ex);
			}
		}

		foreach (string rootFolder in CollectionsMarshal.AsSpan(rootFolders))
		{
			try
			{
				// Deepest folders first, so a folder is empty by the time it is checked. Folders that still contain anything stay.
				List<string> subfolders = [.. Directory.EnumerateDirectories(rootFolder, "*", SiloSourceScan.RecursiveFolderEnumeration)];
				subfolders.Sort(static (left, right) => right.Length.CompareTo(left.Length));
				subfolders.Add(rootFolder);
				foreach (string folder in CollectionsMarshal.AsSpan(subfolders))
				{
					if (!Directory.EnumerateFileSystemEntries(folder).Any())
						Directory.Delete(folder);
				}
			}
			catch (Exception ex)
			{
				Logger.Write(ex);
			}
		}

		return notDeletedCount;
	}

	#endregion

	#region Extracting files

	internal async void ExtractSelected_Click()
	{
		if (selectedEntries.Count == 0)
		{
			MainInfoBar.WriteWarning("Select the files or folders to extract first.");
			return;
		}

		List<SiloCatalogEntry> entries = new(selectedEntries.Count);
		foreach (SiloEntryItem selectedEntry in CollectionsMarshal.AsSpan(selectedEntries))
			entries.Add(selectedEntry.Entry);
		await ExtractEntriesAsync(entries);
	}

	internal async void ExtractAll_Click()
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null)
			return;

		await ExtractEntriesAsync(container.GetChildren(string.Empty));
	}

	/// <summary>
	/// The selected entries with everything inside the selected folders, each with its path relative to the parent of the
	/// selected entry, so a selected folder is recreated with its own name. Folders come first and parents before their children.
	/// </summary>
	private static List<(SiloCatalogEntry Entry, string RelativePath)> GetEntriesToExtract(SiloContainer container, List<SiloCatalogEntry> selectedEntries)
	{
		List<(SiloCatalogEntry Entry, string RelativePath)> result = [];
		HashSet<string> addedPaths = new(StringComparer.OrdinalIgnoreCase);
		foreach (SiloCatalogEntry selectedEntry in CollectionsMarshal.AsSpan(selectedEntries))
		{
			string baseParentPath = SiloContainer.GetParentPath(selectedEntry.Path);
			List<SiloCatalogEntry> entriesToExtract = container.GetEntryAndDescendants(selectedEntry.Path);
			entriesToExtract.Sort(static (left, right) => left.IsFolder != right.IsFolder
				? (left.IsFolder ? -1 : 1)
				: left.Path.Length.CompareTo(right.Path.Length));
			foreach (SiloCatalogEntry entry in CollectionsMarshal.AsSpan(entriesToExtract))
			{
				if (addedPaths.Add(entry.Path))
					result.Add((entry, baseParentPath.Length == 0 ? entry.Path : entry.Path[(baseParentPath.Length + 1)..]));
			}
		}
		return result;
	}

	/// <summary>
	/// Extracts the entries to a folder the user picks. Selected folders are recreated with everything inside them.
	/// </summary>
	private async Task ExtractEntriesAsync(List<SiloCatalogEntry> entries)
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || !AreElementsEnabled)
			return;

		if (entries.Count == 0)
		{
			MainInfoBar.WriteInfo("The silo is empty, there is nothing to extract.");
			return;
		}

		try
		{
			string? destinationRoot = FileDialogHelper.ShowDirectoryPickerDialog();
			if (string.IsNullOrEmpty(destinationRoot))
				return;

			List<SiloExtractRequest> requests = [];
			HashSet<string> plannedDestinations = new(StringComparer.OrdinalIgnoreCase);
			ConflictChoice? choiceForAll = null;
			long totalBytes = 0L;
			int fileCount = 0;
			int skippedCount = 0;

			// Plain list enumeration, because the conflict dialogs are awaited inside this loop.
			foreach ((SiloCatalogEntry entry, string relativePath) in GetEntriesToExtract(container, entries))
			{
				string destinationPath = Path.Join(destinationRoot, relativePath);
				if (entry.IsFolder)
				{
					requests.Add(new SiloExtractRequest(entry, destinationPath, replaceExisting: false));
					continue;
				}

				bool replaceExisting = false;
				if (File.Exists(destinationPath) || Directory.Exists(destinationPath) || plannedDestinations.Contains(destinationPath))
				{
					bool canReplace = File.Exists(destinationPath) && !plannedDestinations.Contains(destinationPath);
					ConflictChoice choice;
					if (choiceForAll is ConflictChoice rememberedChoice)
					{
						choice = rememberedChoice;
					}
					else
					{
						(choice, bool applyToAll) = await AskConflictChoiceAsync(string.Concat("\"", destinationPath, "\" already exists."), canReplace);
						if (applyToAll)
							choiceForAll = choice;
					}

					if (choice == ConflictChoice.Skip)
					{
						skippedCount++;
						continue;
					}

					if (choice == ConflictChoice.Replace && canReplace)
						replaceExisting = true;
					else
						destinationPath = GetUniqueFileSystemPath(plannedDestinations, destinationPath);
				}

				_ = plannedDestinations.Add(destinationPath);
				requests.Add(new SiloExtractRequest(entry, destinationPath, replaceExisting));
				totalBytes += entry.Length;
				fileCount++;
			}

			if (fileCount == 0 && requests.Count == 0)
			{
				MainInfoBar.WriteInfo("Nothing was extracted because every item was skipped.");
				return;
			}

			Progress<long> progress = CreateByteProgress(totalBytes);
			bool completed = await RunOperationAsync(string.Concat("Extracting ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file..." : " files..."), isCancellable: true, isIndeterminate: false, cancellationToken =>
				Task.Run(() => container.ExtractAsync(requests, progress, cancellationToken), cancellationToken));
			if (completed)
			{
				MainInfoBar.WriteSuccess(string.Concat("Extracted ", fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file" : " files", " (", HomeVM.FormatDataSize(totalBytes), ") to ", destinationRoot, ".",
					skippedCount > 0 ? string.Concat(" Skipped ", skippedCount.ToString(CultureInfo.CurrentCulture), ".") : string.Empty));
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Returns a path such as "Report (2).pdf" that exists neither on the disk nor in the planned destinations.
	/// </summary>
	private static string GetUniqueFileSystemPath(HashSet<string> plannedDestinations, string path)
	{
		string folder = Path.GetDirectoryName(path) ?? string.Empty;
		string nameWithoutExtension = Path.GetFileNameWithoutExtension(path);
		string extension = Path.GetExtension(path);
		for (int number = 2; ; number++)
		{
			string candidate = Path.Join(folder, string.Concat(nameWithoutExtension, " (", number.ToString(CultureInfo.InvariantCulture), ")", extension));
			if (!Path.Exists(candidate) && !plannedDestinations.Contains(candidate))
				return candidate;
		}
	}

	#endregion

	#region Removing, renaming and creating entries

	internal void RemoveSelected_Click()
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || !AreElementsEnabled)
			return;

		if (selectedEntries.Count == 0)
		{
			MainInfoBar.WriteWarning("Select the files or folders to remove first.");
			return;
		}

		List<string> paths = new(selectedEntries.Count);
		foreach (SiloEntryItem selectedEntry in CollectionsMarshal.AsSpan(selectedEntries))
			paths.Add(selectedEntry.FullPath);

		string description = paths.Count == 1
			? string.Concat("\"", SiloContainer.GetName(paths[0]), "\"")
			: string.Concat(paths.Count.ToString(CultureInfo.CurrentCulture), " items");
		SecureVaultDialogs.ShowDestructiveHoldConfirmationDialog(
			titleText: "Remove from silo",
			warningText: string.Concat("This permanently removes ", description, " from the silo, including everything inside the selected folders. Keep holding the circular button for two seconds to confirm."),
			holdDurationMilliseconds: 2000,
			confirmedAction: () => _ = RemoveEntriesAfterHoldConfirmationAsync(container, paths, description),
			titleStyle: GetAppStyle("SubtitleTextBlockStyle"));
	}

	/// <summary>
	/// Runs after the removal was confirmed. Every exception is handled and reported by <see cref="RunOperationAsync"/>.
	/// </summary>
	private async Task RemoveEntriesAfterHoldConfirmationAsync(SiloContainer container, List<string> paths, string description)
	{
		// The silo could have been locked while the confirmation dialog was open.
		if (!ReferenceEquals(OpenedSilo?.Container, container))
			return;

		bool completed = await RunOperationAsync("Removing...", isCancellable: false, isIndeterminate: true, cancellationToken =>
			Task.Run(() => container.RemoveAsync(paths, cancellationToken), cancellationToken));
		AfterContentChanged();
		if (completed)
			MainInfoBar.WriteSuccess(string.Concat("Removed ", description, " from the silo."));
	}

	/// <summary>
	/// Moves the right-clicked entry from the current folder into its parent folder.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	internal async void MoveEntryUp_Click(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { Tag: SiloEntryItem item } && CurrentFolderPath.Length > 0)
			await MoveEntriesAsync([item.Entry], SiloContainer.GetParentPath(CurrentFolderPath));
	}

	private async Task MoveEntriesAsync(List<SiloCatalogEntry> entries, string destinationFolder)
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || !AreElementsEnabled)
			return;

		List<string> paths = new(entries.Count);
		foreach (SiloCatalogEntry entry in CollectionsMarshal.AsSpan(entries))
			paths.Add(entry.Path);

		bool completed = await RunOperationAsync("Moving...", isCancellable: false, isIndeterminate: true, cancellationToken =>
			Task.Run(() => container.MoveAsync(paths, destinationFolder, cancellationToken), cancellationToken));
		AfterContentChanged();
		if (completed)
		{
			string destinationName = destinationFolder.Length == 0 ? OpenedSiloName : SiloContainer.GetName(destinationFolder);
			MainInfoBar.WriteSuccess(string.Concat("Moved ", paths.Count == 1 ? string.Concat("\"", SiloContainer.GetName(paths[0]), "\"") : string.Concat(paths.Count.ToString(CultureInfo.CurrentCulture), " items"), " to \"", destinationName, "\"."));
		}
	}

	/// <summary>
	/// Shows the selected file in the viewer of the app.
	/// </summary>
	internal void OpenSelected_Click()
	{
		if (selectedEntries.Count == 1)
			OpenFile(selectedEntries[0]);
	}

	/// <summary>
	/// Shows the selected file as text, for a type of file that has no viewer in the app.
	/// </summary>
	internal void OpenSelectedAsText_Click()
	{
		if (selectedEntries.Count == 1)
			OpenFile(selectedEntries[0], asText: true);
	}

	/// <summary>
	/// Shows a file in the viewer of the app. It is decrypted in memory while the viewer reads it, and nothing is written to the disk.
	/// </summary>
	internal async void OpenFile(SiloEntryItem entry, bool asText = false)
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || entry.IsFolder || !AreElementsEnabled)
			return;

		bool canOpenAsText = SiloFileViewer.CanOpenAsText(entry.Entry);
		if (asText ? !canOpenAsText : !SiloFileViewer.CanOpen(entry.Entry))
		{
			MainInfoBar.WriteInfo(string.Concat("\"", entry.Name, canOpenAsText
				? "\" has no viewer in the app. Use \"Open as text\" to show it as text, or extract it to open it with another app."
				: "\" can't be shown in the app. Extract it to open it with another app."));
			return;
		}

		// The previous and next buttons of the viewer go through the files of the folder in the order of the list.
		List<SiloCatalogEntry> folder = new(Entries.Count);
		foreach (SiloEntryItem item in Entries)
			folder.Add(item.Entry);

		try
		{
			await SiloFileViewer.ShowAsync(container, entry.Entry, folder, asText);
		}
		catch (Exception ex)
		{
			// A file that fails because its silo was locked while it loaded isn't an error.
			if (container.IsAvailable)
				MainInfoBar.WriteError(ex);
		}
	}

	internal async void RenameSelected_Click()
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || !AreElementsEnabled || selectedEntries.Count != 1)
			return;

		SiloEntryItem entry = selectedEntries[0];
		try
		{
			string? newName = await ShowTextInputDialogAsync(entry.IsFolder ? "Rename folder" : "Rename file", "New name", entry.Name, "Rename", splitExtension: !entry.IsFolder);
			if (newName is null || string.Equals(newName, entry.Name, StringComparison.Ordinal))
				return;

			if (!SiloContainer.IsValidName(newName))
			{
				MainInfoBar.WriteWarning("Enter a valid name. It can't contain characters such as \\ / : * ? \" < > |, and it can't end with a space or a period.");
				return;
			}

			bool completed = await RunOperationAsync("Renaming...", isCancellable: false, isIndeterminate: true, cancellationToken =>
				Task.Run(() => container.RenameAsync(entry.FullPath, newName, cancellationToken), cancellationToken));
			AfterContentChanged();
			if (completed)
				MainInfoBar.WriteSuccess(string.Concat("Renamed \"", entry.Name, "\" to \"", newName, "\"."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	internal async void NewFolder_Click()
	{
		SiloContainer? container = OpenedSilo?.Container;
		if (container is null || !AreElementsEnabled)
			return;

		try
		{
			string? folderName = await ShowTextInputDialogAsync("New folder", "Folder name", "New folder", "Create");
			if (folderName is null)
				return;

			if (!SiloContainer.IsValidName(folderName))
			{
				MainInfoBar.WriteWarning("Enter a valid name. It can't contain characters such as \\ / : * ? \" < > |, and it can't end with a space or a period.");
				return;
			}

			string folderPath = SiloContainer.CombinePath(CurrentFolderPath, folderName);
			bool completed = await RunOperationAsync("Creating the folder...", isCancellable: false, isIndeterminate: true, cancellationToken =>
				Task.Run(() => container.CreateFolderAsync(folderPath, cancellationToken), cancellationToken));
			AfterContentChanged();
			if (completed)
				MainInfoBar.WriteSuccess(string.Concat("Created the folder \"", folderName, "\"."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	#endregion

	#region Conflicts

	private enum ConflictChoice
	{
		Replace,
		KeepBoth,
		Skip
	}

	/// <summary>
	/// Asks what to do with an item that already exists: replace it, keep both or skip it.
	/// </summary>
	private static async Task<(ConflictChoice Choice, bool ApplyToAll)> AskConflictChoiceAsync(string message, bool canReplace)
	{
		CheckBox applyToAllCheckBox = new()
		{
			Content = "Do this for all remaining conflicts"
		};
		StackPanel contentPanel = new()
		{
			Width = 420D,
			Spacing = 12D
		};
		contentPanel.Children.Add(new TextBlock
		{
			Text = canReplace
				? message
				: string.Concat(message, " It can't be replaced, so it can only be kept next to the existing one or skipped."),
			TextWrapping = TextWrapping.Wrap
		});
		contentPanel.Children.Add(applyToAllCheckBox);

		using ContentDialogV2 conflictDialog = new()
		{
			Title = "The item already exists",
			Content = contentPanel,
			PrimaryButtonText = "Replace",
			IsPrimaryButtonEnabled = canReplace,
			SecondaryButtonText = "Keep both",
			CloseButtonText = "Skip",
			DefaultButton = ContentDialogButton.Secondary
		};

		ContentDialogResult result = await conflictDialog.ShowAsync();
		ConflictChoice choice = result switch
		{
			ContentDialogResult.Primary => ConflictChoice.Replace,
			ContentDialogResult.Secondary => ConflictChoice.KeepBoth,
			_ => ConflictChoice.Skip
		};
		return (choice, applyToAllCheckBox.IsChecked == true);
	}

	#endregion

	#region Cleanup

	/// <summary>
	/// Locks every silo when the app closes, which clears their keys and closes their files,
	/// and deletes the decrypted copies that were made for File Explorer.
	/// </summary>
	public void Dispose()
	{
		if (isDisposed)
			return;

		isDisposed = true;
		try
		{
			cancelRunningOperation?.Invoke();
		}
		catch (ObjectDisposedException)
		{
			// The operation already finished.
		}

		passkeyCeremony.Cancel();

		// While the app closes, a drive that couldn't save its latest changes can only be logged, and locking logs it.
		foreach (SiloItem silo in Silos)
			_ = silo.Lock();

		ClearContentThumbnails();
		DeleteDragOutFolder();
	}

	#endregion

	#region Passkey host

	/// <summary>
	/// Connects the shared passkey implementation to one unlocked silo.
	/// </summary>
	private sealed class SiloPasskeyHost(SecureVaultSilosVM owner, SiloItem silo) : IPasskeyStoreHost
	{
		public PasskeyProfile PasskeyProfile => SiloContainer.SiloPasskeyProfile;

		public PasskeyCeremonyTracker PasskeyCeremony => owner.passkeyCeremony;

		public bool IsPasskeyOperationInProgress
		{
			get => owner.IsPasskeyOperationInProgress;
			set => owner.IsPasskeyOperationInProgress = value;
		}

		public bool IsStoreStillUnlocked(string storeId) => silo.Container is SiloContainer container && string.Equals(container.SiloId, storeId, StringComparison.Ordinal);

		public List<TotpVaultPasskeyRecord> ReadPasskeyRecords(string storeId) => GetContainer(storeId).GetPasskeyRecords();

		public void WritePasskeyRecords(string storeId, List<TotpVaultPasskeyRecord> records) => GetContainer(storeId).WritePasskeyRecords(records);

		public byte[]? TryUnwrapDataKeyWithPassword(string storeId, byte[] passwordBytes) => GetContainer(storeId).TryUnwrapMasterKeyWithPassword(passwordBytes);

		public T UseDataKey<T>(Func<byte[], T> action) => (silo.Container ?? throw new InvalidOperationException("The silo is locked.")).UseMasterKey(action);

		public void ReportPasskeySuccess(string message) => owner.MainInfoBar.WriteSuccess(message);

		public void ReportPasskeyStatusFallback(InfoBarSeverity severity, string message)
		{
			if (severity == InfoBarSeverity.Success)
				owner.MainInfoBar.WriteSuccess(message);
			else if (severity == InfoBarSeverity.Informational)
				owner.MainInfoBar.WriteInfo(message);
			else
				owner.MainInfoBar.WriteWarning(message);
		}

		private SiloContainer GetContainer(string storeId) => silo.Container is SiloContainer container && string.Equals(container.SiloId, storeId, StringComparison.Ordinal)
			? container
			: throw new InvalidDataException("The silo is no longer unlocked. Unlock it and try again.");
	}

	#endregion
}

/// <summary>
/// A silo in the list of the Silos section.
/// While it is locked only its name and size are known and displayed.
/// </summary>
internal sealed partial class SiloItem : ViewModelBase
{
	private const string LockedGlyph = "\uE72E";
	private const string UnlockedGlyph = "\uE785";
	private const string MissingGlyph = "\uE7BA";

	internal SiloItem(string filePath)
	{
		FilePath = filePath;
		Name = GetNameFromPath(filePath);
		Refresh();
	}

	internal string FilePath { get; private set => SP(ref field, value); } = string.Empty;
	internal string Name { get; private set => SP(ref field, value); } = string.Empty;
	internal SiloContainer? Container { get; private set; }
	internal bool IsUnlocked => Container is not null;
	internal bool IsMissing { get; private set => SP(ref field, value); }
	internal string SizeText { get; private set => SP(ref field, value); } = string.Empty;
	internal string StatusText { get; private set => SP(ref field, value); } = string.Empty;
	internal string StatusGlyph { get; private set => SP(ref field, value); } = LockedGlyph;
	internal string ContentsText { get; private set => SP(ref field, value); } = string.Empty;
	internal string UsageText { get; private set => SP(ref field, value); } = string.Empty;
	internal double UsagePercent { get; private set => SP(ref field, value); }
	internal Visibility UnlockedDetailsVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;
	internal bool IsUnlockedState { get; private set => SP(ref field, value); }

	private static string GetNameFromPath(string filePath) => Path.GetFileNameWithoutExtension(filePath);

	internal void Attach(SiloContainer container)
	{
		Container = container;
		FilePath = container.FilePath;
		Name = GetNameFromPath(FilePath);
		Refresh();
	}

	/// <summary>
	/// Clears the key, closes the file and hides everything except the name and the size. Returns the error of the drive's final commit when the
	/// silo was open as a drive and its latest changes couldn't be saved, otherwise null. The silo is locked either way.
	/// </summary>
	internal Exception? Lock()
	{
		// The drive closes first and commits what it changed while the key is still there.
		Exception? driveError = CloseDriveBeforeLock();

		SiloContainer? container = Container;
		Container = null;
		container?.Dispose();
		Refresh();
		return driveError;
	}

	internal void UpdatePath(string newPath)
	{
		FilePath = newPath;
		Name = GetNameFromPath(newPath);
		Refresh();
	}

	/// <summary>
	/// Updates the displayed size, state and, while unlocked, the content statistics.
	/// </summary>
	internal void Refresh()
	{
		IsUnlockedState = IsUnlocked;
		if (Container is SiloContainer container)
		{
			IsMissing = false;
			SizeText = HomeVM.FormatDataSize(container.FileLength);
			StatusText = DriveStatusText ?? "Unlocked";
			StatusGlyph = UnlockedGlyph;
			RefreshStatistics();
			return;
		}

		ContentsText = string.Empty;
		UsageText = string.Empty;
		UsagePercent = 0D;
		UnlockedDetailsVisibility = Visibility.Collapsed;
		try
		{
			FileInfo fileInfo = new(FilePath);
			IsMissing = !fileInfo.Exists;
			SizeText = IsMissing ? "Unavailable" : HomeVM.FormatDataSize(fileInfo.Length);
		}
		catch (Exception)
		{
			IsMissing = true;
			SizeText = "Unavailable";
		}

		StatusText = IsMissing ? "File not found" : "Locked";
		StatusGlyph = IsMissing ? MissingGlyph : LockedGlyph;
	}

	/// <summary>
	/// Updates the number of files and the used space of an unlocked silo.
	/// </summary>
	internal void RefreshStatistics()
	{
		if (Container is not SiloContainer container)
		{
			Refresh();
			return;
		}

		int fileCount = container.FileCount;
		int folderCount = container.FolderCount;
		long usedBytes = (long)container.UsedBlocks * SiloContainer.BlockPayloadSizeInBytes;
		long capacity = container.CapacityInBytes;
		SizeText = HomeVM.FormatDataSize(container.FileLength);
		ContentsText = string.Concat(
			fileCount.ToString(CultureInfo.CurrentCulture), fileCount == 1 ? " file in " : " files in ",
			folderCount.ToString(CultureInfo.CurrentCulture), folderCount == 1 ? " folder" : " folders");
		UsageText = string.Concat(HomeVM.FormatDataSize(usedBytes), " used, ", HomeVM.FormatDataSize(Math.Max(0L, capacity - usedBytes)), " free");
		UsagePercent = capacity <= 0L ? 0D : Math.Clamp(usedBytes * 100D / capacity, 0D, 100D);
		UnlockedDetailsVisibility = Visibility.Visible;
	}
}

/// <summary>
/// A folder or a file in the content list of the opened silo.
/// </summary>
internal sealed class SiloEntryItem(SiloCatalogEntry entry)
{
	internal SiloCatalogEntry Entry => entry;
	internal string Name => entry.Name;
	internal string FullPath => entry.Path;
	internal bool IsFolder => entry.IsFolder;
	internal string SizeText => entry.IsFolder ? "Folder" : HomeVM.FormatDataSize(entry.Length);
	internal string ModifiedText => new DateTime(entry.LastWriteTimeUtcTicks, DateTimeKind.Utc).ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
}

/// <summary>
/// The files and folders found in the items the user selected or dropped, with their paths relative to the target folder in the silo.
/// </summary>
internal sealed class SiloSourceScan
{
	// Used to find every subfolder of a dropped folder so empty folders are kept too.
	internal static readonly EnumerationOptions RecursiveFolderEnumeration = new()
	{
		IgnoreInaccessible = true,
		RecurseSubdirectories = true,
		AttributesToSkip = System.IO.FileAttributes.None,
		ReturnSpecialDirectories = false,
		MaxRecursionDepth = int.MaxValue
	};

	internal List<SiloSourceItem> Items { get; } = [];

	// The dropped or selected folders, used to delete the folders that became empty when the originals are deleted.
	internal List<string> RootFolders { get; } = [];
	internal int UnreadableCount { get; private set; }

	internal static SiloSourceScan Create(List<string> files, List<string> folders, CancellationToken cancellationToken)
	{
		SiloSourceScan scan = new();
		foreach (string file in CollectionsMarshal.AsSpan(files))
		{
			cancellationToken.ThrowIfCancellationRequested();
			scan.AddFile(file, Path.GetFileName(file));
		}

		foreach (string folder in CollectionsMarshal.AsSpan(folders))
		{
			cancellationToken.ThrowIfCancellationRequested();
			string rootFolder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
			if (!Directory.Exists(rootFolder))
			{
				scan.UnreadableCount++;
				continue;
			}

			// A drive root such as "D:\" has no folder name, so the drive letter is used.
			string rootName = Path.GetFileName(rootFolder);
			if (rootName.Length == 0)
				rootName = rootFolder.Replace(":", string.Empty, StringComparison.Ordinal).Replace("\\", string.Empty, StringComparison.Ordinal);
			if (!SiloContainer.IsValidName(rootName))
				rootName = "Folder";

			scan.RootFolders.Add(rootFolder);
			scan.AddFolder(rootName);
			foreach (string subfolder in Directory.EnumerateDirectories(rootFolder, "*", RecursiveFolderEnumeration))
			{
				cancellationToken.ThrowIfCancellationRequested();
				scan.AddFolder(string.Concat(rootName, "\\", Path.GetRelativePath(rootFolder, subfolder)));
			}

			// The "*" extension makes GetFilesFast return every file instead of only the App Control file types.
			(IEnumerable<string> foundFiles, int _) = FileUtility.GetFilesFast(new[] { rootFolder }, null, [FileUtility.AllFilesExtensionFilter], cancellationToken);
			foreach (string foundFile in foundFiles)
			{
				cancellationToken.ThrowIfCancellationRequested();
				scan.AddFile(foundFile, string.Concat(rootName, "\\", Path.GetRelativePath(rootFolder, foundFile)));
			}
		}

		// Folders before files, and parents before their children, so the plan is built top-down.
		scan.Items.Sort(static (left, right) => left.IsFolder != right.IsFolder
			? (left.IsFolder ? -1 : 1)
			: left.RelativePath.Length.CompareTo(right.RelativePath.Length));
		return scan;
	}

	private void AddFolder(string relativePath)
	{
		if (IsValidRelativePath(relativePath))
			Items.Add(new SiloSourceItem(null, relativePath, isFolder: true, length: 0L));
		else
			UnreadableCount++;
	}

	private void AddFile(string sourcePath, string relativePath)
	{
		try
		{
			FileInfo fileInfo = new(sourcePath);
			if (!fileInfo.Exists || !IsValidRelativePath(relativePath))
			{
				UnreadableCount++;
				return;
			}
			Items.Add(new SiloSourceItem(sourcePath, relativePath, isFolder: false, length: fileInfo.Length));
		}
		catch (Exception ex)
		{
			UnreadableCount++;
			Logger.Write(ex);
		}
	}

	private static bool IsValidRelativePath(string relativePath)
	{
		foreach (Range segmentRange in relativePath.AsSpan().Split(SiloContainer.PathSeparator))
		{
			if (!SiloContainer.IsValidName(relativePath[segmentRange]))
				return false;
		}
		return relativePath.Length > 0;
	}
}

/// <summary>
/// A file or folder to add, with its path relative to the target folder in the silo. <see cref="SourcePath"/> is null for folders.
/// </summary>
internal sealed class SiloSourceItem(string? sourcePath, string relativePath, bool isFolder, long length)
{
	internal string? SourcePath => sourcePath;
	internal string RelativePath => relativePath;
	internal bool IsFolder => isFolder;
	internal long Length => length;
}

#region Shared Secure Vault building blocks

// IMPORTANT: The Tokens section's vault file format depends on these implementations, so any change here must keep
// 100% backward compatibility with existing vault JSON files and existing silo files.

/// <summary>
/// Cryptographic primitives and binary helpers shared by the TOTP vault and the encrypted silos.
/// </summary>
internal static class SecureVaultCryptography
{
	internal const int SaltSizeInBytes = 32;
	internal const int AesKeySizeInBytes = 32;
	internal const int AesGcmNonceSizeInBytes = 12;
	internal const int AesGcmTagSizeInBytes = 16;
	internal const int PasswordKdfIterations = 1000000;
	internal const int CryptProtectMemoryBlockSizeInBytes = 16;
	private const uint CRYPTPROTECTMEMORY_SAME_PROCESS = 0U;

	internal static byte[] CreatePinnedByteArray(int length) => GC.AllocateUninitializedArray<byte>(length, pinned: true);

	private static void ValidateMemoryProtectionBuffer(byte[] buffer)
	{
		ArgumentNullException.ThrowIfNull(buffer);
		if (buffer.Length == 0 || (buffer.Length % CryptProtectMemoryBlockSizeInBytes) != 0)
			throw new CryptographicException(string.Concat("The memory protection buffer length must be a non-zero multiple of ", CryptProtectMemoryBlockSizeInBytes.ToString(CultureInfo.InvariantCulture), " bytes."));
	}

	internal static int RoundUpToCryptProtectMemoryBlockSize(int bufferLength)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferLength);

		int remainder = bufferLength % CryptProtectMemoryBlockSizeInBytes;
		return remainder == 0 ? bufferLength : checked(bufferLength + (CryptProtectMemoryBlockSizeInBytes - remainder));
	}

	internal static void ProtectMemoryInPlace(byte[] buffer)
	{
		ValidateMemoryProtectionBuffer(buffer);
		GCHandle pinnedBuffer = GCHandle.Alloc(buffer, GCHandleType.Pinned);
		try
		{
			nint bufferPointer = pinnedBuffer.AddrOfPinnedObject();
			if (NativeMethods.CryptProtectMemory(bufferPointer, (uint)buffer.Length, CRYPTPROTECTMEMORY_SAME_PROCESS) == 0)
				throw new Win32Exception(Marshal.GetLastPInvokeError());
		}
		finally
		{
			pinnedBuffer.Free();
		}
	}

	internal static void UnprotectMemoryInPlace(byte[] buffer)
	{
		ValidateMemoryProtectionBuffer(buffer);
		GCHandle pinnedBuffer = GCHandle.Alloc(buffer, GCHandleType.Pinned);
		try
		{
			nint bufferPointer = pinnedBuffer.AddrOfPinnedObject();
			if (NativeMethods.CryptUnprotectMemory(bufferPointer, (uint)buffer.Length, CRYPTPROTECTMEMORY_SAME_PROCESS) == 0)
				throw new Win32Exception(Marshal.GetLastPInvokeError());
		}
		finally
		{
			pinnedBuffer.Free();
		}
	}

	internal static byte[] EncodePasswordToPinnedUtf8(ReadOnlySpan<char> password)
	{
		if (password.IsEmpty)
			throw new CryptographicException("The vault password is empty.");
		int byteCount = Encoding.UTF8.GetByteCount(password);
		byte[] passwordBytes = CreatePinnedByteArray(byteCount);
		try
		{
			int bytesWritten = Encoding.UTF8.GetBytes(password, passwordBytes);
			if (bytesWritten != byteCount)
				throw new CryptographicException("The vault password was not encoded completely.");
			return passwordBytes;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(passwordBytes);
			throw;
		}
	}

	internal static int GetLengthPrefixedFieldSize(int byteCount) => sizeof(int) + byteCount;

	internal static void WriteInt32LittleEndian(byte[] destination, ref int offset, int value)
	{
		BinaryPrimitives.WriteInt32LittleEndian(destination.AsSpan(offset, sizeof(int)), value);
		offset += sizeof(int);
	}

	internal static void WriteLengthPrefixedUtf8(byte[] destination, ref int offset, string value, int byteCount)
	{
		WriteInt32LittleEndian(destination, ref offset, byteCount);
		int bytesWritten = Encoding.UTF8.GetBytes(value, destination.AsSpan(offset, byteCount));
		if (bytesWritten != byteCount)
			throw new CryptographicException("The TOTP vault associated data metadata string was not written completely.");
		offset += byteCount;
	}

	internal static void WriteLengthPrefixedBytes(byte[] destination, ref int offset, ReadOnlySpan<byte> value)
	{
		WriteInt32LittleEndian(destination, ref offset, value.Length);
		value.CopyTo(destination.AsSpan(offset, value.Length));
		offset += value.Length;
	}

	internal static int ReadInt32LittleEndian(ReadOnlySpan<byte> source, ref int offset)
	{
		EnsurePayloadHasAvailableBytes(source, offset, sizeof(int));
		int value = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(offset, sizeof(int)));
		offset += sizeof(int);
		return value;
	}

	internal static string ReadLengthPrefixedUtf8(ReadOnlySpan<byte> source, ref int offset)
	{
		int byteCount = ReadInt32LittleEndian(source, ref offset);
		if (byteCount < 0)
			throw new InvalidDataException("The TOTP vault plaintext payload contains a negative string length.");
		EnsurePayloadHasAvailableBytes(source, offset, byteCount);
		string value = Encoding.UTF8.GetString(source.Slice(offset, byteCount));
		offset += byteCount;
		return value;
	}

	internal static void EnsurePayloadHasAvailableBytes(ReadOnlySpan<byte> source, int offset, int requiredLength)
	{
		if (requiredLength < 0 || offset < 0 || offset > source.Length || requiredLength > (source.Length - offset))
			throw new InvalidDataException("The TOTP vault plaintext payload is truncated or malformed.");
	}

	internal static byte[]? DecodeBase64Field(string? encodedValue, int minimumLength, int maximumLength)
	{
		if (string.IsNullOrEmpty(encodedValue) || encodedValue.Length > ((maximumLength + 2) / 3 * 4))
			return null;

		byte[] decodedBuffer = new byte[(encodedValue.Length + 3) / 4 * 3];
		if (!Convert.TryFromBase64String(encodedValue, decodedBuffer, out int bytesWritten) || bytesWritten < minimumLength || bytesWritten > maximumLength)
			return null;

		return bytesWritten == decodedBuffer.Length ? decodedBuffer : decodedBuffer.AsSpan(0, bytesWritten).ToArray();
	}

	internal static byte[] CreateVaultAssociatedDataHash(string domain, int version, string vaultId, string purpose, string encryption, string kdf, int kdfIterations, ReadOnlySpan<byte> firstBinaryField, ReadOnlySpan<byte> secondBinaryField, ReadOnlySpan<byte> thirdBinaryField, ReadOnlySpan<byte> fourthBinaryField, ReadOnlySpan<byte> fifthBinaryField)
	{
		int domainByteCount = Encoding.UTF8.GetByteCount(domain);
		int vaultIdByteCount = Encoding.UTF8.GetByteCount(vaultId);
		int purposeByteCount = Encoding.UTF8.GetByteCount(purpose);
		int encryptionByteCount = Encoding.UTF8.GetByteCount(encryption);
		int kdfByteCount = Encoding.UTF8.GetByteCount(kdf);
		int metadataLength = GetLengthPrefixedFieldSize(domainByteCount) + (sizeof(int) * 6) + GetLengthPrefixedFieldSize(vaultIdByteCount) + GetLengthPrefixedFieldSize(purposeByteCount) + GetLengthPrefixedFieldSize(encryptionByteCount) + GetLengthPrefixedFieldSize(kdfByteCount) + GetLengthPrefixedFieldSize(firstBinaryField.Length) + GetLengthPrefixedFieldSize(secondBinaryField.Length) + GetLengthPrefixedFieldSize(thirdBinaryField.Length) + GetLengthPrefixedFieldSize(fourthBinaryField.Length) + GetLengthPrefixedFieldSize(fifthBinaryField.Length);
		byte[] metadata = new byte[metadataLength];
		int offset = 0;
		WriteLengthPrefixedUtf8(metadata, ref offset, domain, domainByteCount);
		WriteInt32LittleEndian(metadata, ref offset, version);
		WriteInt32LittleEndian(metadata, ref offset, AesKeySizeInBytes);
		WriteInt32LittleEndian(metadata, ref offset, AesGcmNonceSizeInBytes);
		WriteInt32LittleEndian(metadata, ref offset, AesGcmTagSizeInBytes);
		WriteInt32LittleEndian(metadata, ref offset, SaltSizeInBytes);
		WriteInt32LittleEndian(metadata, ref offset, kdfIterations);
		WriteLengthPrefixedUtf8(metadata, ref offset, vaultId, vaultIdByteCount);
		WriteLengthPrefixedUtf8(metadata, ref offset, purpose, purposeByteCount);
		WriteLengthPrefixedUtf8(metadata, ref offset, encryption, encryptionByteCount);
		WriteLengthPrefixedUtf8(metadata, ref offset, kdf, kdfByteCount);
		WriteLengthPrefixedBytes(metadata, ref offset, firstBinaryField);
		WriteLengthPrefixedBytes(metadata, ref offset, secondBinaryField);
		WriteLengthPrefixedBytes(metadata, ref offset, thirdBinaryField);
		WriteLengthPrefixedBytes(metadata, ref offset, fourthBinaryField);
		WriteLengthPrefixedBytes(metadata, ref offset, fifthBinaryField);
		if (offset != metadata.Length)
			throw new CryptographicException("The TOTP vault associated data metadata was not written completely.");
		try
		{
			return SHA3_512.HashData(metadata);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(metadata);
		}
	}

	/// <summary>
	/// Derives a purpose specific key from a root key with HKDF-SHA3-512.
	/// The format version is part of the HKDF info so keys of different formats can never collide.
	/// </summary>
	internal static byte[] DerivePurposeKey(ReadOnlySpan<byte> rootKey, string purposeDomain, string storeId, int formatVersion)
	{
		byte[] info = CreatePurposeInfoHash(purposeDomain, storeId, formatVersion);
		byte[] derivedKey = CreatePinnedByteArray(AesKeySizeInBytes);
		try
		{
			HKDF.DeriveKey(HashAlgorithmName.SHA3_512, rootKey, derivedKey, [], info);
			return derivedKey;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(info);
		}
	}

	private static byte[] CreatePurposeInfoHash(string purposeDomain, string storeId, int formatVersion)
	{
		int purposeDomainByteCount = Encoding.UTF8.GetByteCount(purposeDomain);
		int storeIdByteCount = Encoding.UTF8.GetByteCount(storeId);
		int metadataLength = GetLengthPrefixedFieldSize(purposeDomainByteCount) + sizeof(int) + GetLengthPrefixedFieldSize(storeIdByteCount);
		byte[] metadata = new byte[metadataLength];
		int offset = 0;
		WriteLengthPrefixedUtf8(metadata, ref offset, purposeDomain, purposeDomainByteCount);
		WriteInt32LittleEndian(metadata, ref offset, formatVersion);
		WriteLengthPrefixedUtf8(metadata, ref offset, storeId, storeIdByteCount);
		try
		{
			return SHA3_512.HashData(metadata);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(metadata);
		}
	}

	/// <summary>
	/// Wraps a data key with a key derived from the password using PBKDF2-HMAC-SHA3-512 and AES-256-GCM.
	/// The associated data is created by the caller from the freshly generated salt and nonce so every format binds its own context.
	/// </summary>
	internal static TotpVaultKeyWrap CreatePasswordKeyWrap(byte[] dataKey, ReadOnlySpan<byte> passwordBytes, int kdfIterations, Func<byte[], byte[], byte[]> createAssociatedDataHash)
	{
		byte[] passwordKdfSalt = new byte[SaltSizeInBytes];
		byte[] wrapNonce = new byte[AesGcmNonceSizeInBytes];
		byte[] wrapTag = new byte[AesGcmTagSizeInBytes];
		byte[] wrappedKey = new byte[dataKey.Length];
		byte[]? wrappingKey = null;
		byte[]? associatedDataHash = null;
		RandomNumberGenerator.Fill(passwordKdfSalt);
		RandomNumberGenerator.Fill(wrapNonce);
		try
		{
			wrappingKey = CreatePinnedByteArray(AesKeySizeInBytes);
			Rfc2898DeriveBytes.Pbkdf2(passwordBytes, passwordKdfSalt, wrappingKey, kdfIterations, HashAlgorithmName.SHA3_512);
			associatedDataHash = createAssociatedDataHash(passwordKdfSalt, wrapNonce);
			using AesGcm aesGcm = new(wrappingKey, AesGcmTagSizeInBytes);
			aesGcm.Encrypt(wrapNonce, dataKey, wrappedKey, wrapTag, associatedDataHash);
			return new(kdfSalt: Convert.ToBase64String(passwordKdfSalt), nonce: Convert.ToBase64String(wrapNonce), tag: Convert.ToBase64String(wrapTag), wrappedVaultKey: Convert.ToBase64String(wrappedKey));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordKdfSalt);
			CryptographicOperations.ZeroMemory(wrapNonce);
			CryptographicOperations.ZeroMemory(wrapTag);
			CryptographicOperations.ZeroMemory(wrappedKey);
			if (wrappingKey is not null)
				CryptographicOperations.ZeroMemory(wrappingKey);
			if (associatedDataHash is not null)
				CryptographicOperations.ZeroMemory(associatedDataHash);
		}
	}

	/// <summary>
	/// Unwraps a data key that was wrapped by <see cref="CreatePasswordKeyWrap"/>.
	/// Throws <see cref="CryptographicException"/> (AuthenticationTagMismatchException) when the password is wrong or the data was modified.
	/// The returned key is pinned and must be cleared by the caller.
	/// </summary>
	internal static byte[] UnwrapKeyWithPassword(ReadOnlySpan<byte> passwordBytes, byte[] passwordKdfSalt, byte[] wrapNonce, byte[] wrapTag, byte[] wrappedKey, int kdfIterations, byte[] associatedDataHash)
	{
		byte[] dataKey = CreatePinnedByteArray(AesKeySizeInBytes);
		byte[]? wrappingKey = null;
		try
		{
			wrappingKey = CreatePinnedByteArray(AesKeySizeInBytes);
			Rfc2898DeriveBytes.Pbkdf2(passwordBytes, passwordKdfSalt, wrappingKey, kdfIterations, HashAlgorithmName.SHA3_512);
			using AesGcm aesGcm = new(wrappingKey, AesGcmTagSizeInBytes);
			aesGcm.Decrypt(wrapNonce, wrappedKey, wrapTag, dataKey, associatedDataHash);
			return dataKey;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(dataKey);
			throw;
		}
		finally
		{
			if (wrappingKey is not null)
				CryptographicOperations.ZeroMemory(wrappingKey);
		}
	}
}

/// <summary>
/// Password rules and the password strength meter shared by the vault and the silos.
/// </summary>
internal static class SecureVaultPasswordPolicy
{
	internal const int MinimumVaultPasswordLength = 6;
	internal const int PasswordStrengthMaximumScore = 6;
	internal static readonly Color PasswordStrengthNeutralColor = Color.FromArgb(255, 148, 163, 184);
	private static readonly Color PasswordStrengthWeakColor = Color.FromArgb(255, 220, 38, 38);
	private static readonly Color PasswordStrengthFairColor = Color.FromArgb(255, 245, 128, 32);
	private static readonly Color PasswordStrengthGoodColor = Color.FromArgb(255, 245, 208, 66);
	private static readonly Color PasswordStrengthStrongColor = Color.FromArgb(255, 18, 160, 78);
	private static readonly Color PasswordStrengthVeryStrongColor = Color.FromArgb(255, 5, 150, 105);
	private static readonly Color PasswordStrengthExcellentColor = Color.FromArgb(255, 2, 132, 199);

	internal static string GetDefaultPasswordStrengthText() => string.Concat("Password requirements: at least ", MinimumVaultPasswordLength.ToString(CultureInfo.InvariantCulture), " characters with lowercase, uppercase, and number. Spaces and symbols improve strength.");

	/// <param name="subjectName">
	/// What the password protects, used in the messages. For example "vault" or "silo".
	/// </param>
	internal static bool TryValidatePasswordPair(ReadOnlySpan<char> password, ReadOnlySpan<char> confirmationPassword, Action<string> writeWarning, string subjectName = "vault")
	{
		if (password.IsEmpty || confirmationPassword.IsEmpty)
		{
			writeWarning(string.Concat("Enter the new ", subjectName, " password in both boxes first."));
			return false;
		}
		if (!TryValidateVaultPassword(password, out string passwordValidationMessage, subjectName))
		{
			writeWarning(passwordValidationMessage);
			return false;
		}
		if (!password.SequenceEqual(confirmationPassword))
		{
			writeWarning(string.Concat("The new ", subjectName, " passwords do not match exactly."));
			return false;
		}
		return true;
	}

	internal static bool TryValidateVaultPassword(ReadOnlySpan<char> password, out string validationMessage, string subjectName = "vault")
	{
		PasswordStrengthEvaluation evaluation = EvaluatePasswordStrength(password);
		if (evaluation.HasMinimumLength && evaluation.HasLowercase && evaluation.HasUppercase && evaluation.HasDigit)
		{
			validationMessage = string.Empty;
			return true;
		}
		List<string> missingRequirements = new(capacity: 4);
		if (!evaluation.HasMinimumLength)
			missingRequirements.Add(string.Concat(MinimumVaultPasswordLength.ToString(CultureInfo.InvariantCulture), "+ characters"));
		if (!evaluation.HasLowercase)
			missingRequirements.Add("a lowercase letter");
		if (!evaluation.HasUppercase)
			missingRequirements.Add("an uppercase letter");
		if (!evaluation.HasDigit)
			missingRequirements.Add("a number");
		validationMessage = string.Concat("The ", subjectName, " password must include ", FormatPasswordRuleList(missingRequirements), ". Spaces and symbols are optional bonuses.");
		return false;
	}

	internal static void UpdatePasswordStrengthPresentation(ProgressBar progressBar, TextBlock textBlock, ReadOnlySpan<char> password)
	{
		PasswordStrengthEvaluation evaluation = EvaluatePasswordStrength(password);
		SolidColorBrush strengthBrush = new(evaluation.DisplayColor);
		textBlock.Text = evaluation.SummaryText;
		progressBar.Foreground = strengthBrush;
		progressBar.Value = evaluation.Score;
	}

	internal static PasswordStrengthEvaluation EvaluatePasswordStrength(ReadOnlySpan<char> password)
	{
		if (password.IsEmpty)
			return new(score: 0, hasMinimumLength: false, hasLowercase: false, hasUppercase: false, hasDigit: false, summaryText: GetDefaultPasswordStrengthText(), displayColor: PasswordStrengthNeutralColor);
		bool hasLowercase = false;
		bool hasUppercase = false;
		bool hasDigit = false;
		bool hasSpace = false;
		bool hasSymbol = false;
		for (int index = 0; index < password.Length; index++)
		{
			char currentCharacter = password[index];
			if (char.IsLower(currentCharacter))
			{
				hasLowercase = true;
				continue;
			}
			if (char.IsUpper(currentCharacter))
			{
				hasUppercase = true;
				continue;
			}
			if (char.IsDigit(currentCharacter))
			{
				hasDigit = true;
				continue;
			}
			if (char.IsWhiteSpace(currentCharacter))
			{
				hasSpace = true;
				continue;
			}
			hasSymbol = true;
		}
		bool hasMinimumLength = password.Length >= MinimumVaultPasswordLength;
		int score = 0;
		if (hasMinimumLength)
			score++;
		if (hasLowercase)
			score++;
		if (hasUppercase)
			score++;
		if (hasDigit)
			score++;
		if (hasSymbol)
			score++;
		if (hasSpace)
			score++;
		List<string> missingRequired = new(capacity: 4);
		if (!hasMinimumLength)
			missingRequired.Add(string.Concat(MinimumVaultPasswordLength.ToString(CultureInfo.InvariantCulture), "+ characters"));
		if (!hasLowercase)
			missingRequired.Add("lowercase");
		if (!hasUppercase)
			missingRequired.Add("uppercase");
		if (!hasDigit)
			missingRequired.Add("number");
		List<string> missingBonus = new(capacity: 2);
		if (!hasSymbol)
			missingBonus.Add("symbol");
		if (!hasSpace)
			missingBonus.Add("space");
		string strengthLabel = score switch
		{
			<= 1 => "Weak",
			2 => "Fair",
			3 => "Good",
			4 => "Strong",
			5 => "Very strong",
			_ => "Excellent"
		};
		Color displayColor = score switch
		{
			<= 1 => PasswordStrengthWeakColor,
			2 => PasswordStrengthFairColor,
			3 => PasswordStrengthGoodColor,
			4 => PasswordStrengthStrongColor,
			5 => PasswordStrengthVeryStrongColor,
			_ => PasswordStrengthExcellentColor
		};
		string summaryText = missingRequired.Count > 0
			? string.Concat("Password strength: ", strengthLabel, " (", score.ToString(CultureInfo.InvariantCulture), "/", PasswordStrengthMaximumScore.ToString(CultureInfo.InvariantCulture), "). Required: add ", FormatPasswordRuleList(missingRequired), ". Bonus: add ", FormatPasswordRuleList(missingBonus), " for extra strength.")
			: missingBonus.Count > 0
				? string.Concat("Password strength: ", strengthLabel, " (", score.ToString(CultureInfo.InvariantCulture), "/", PasswordStrengthMaximumScore.ToString(CultureInfo.InvariantCulture), "). Meets all required rules. Bonus: add ", FormatPasswordRuleList(missingBonus), " for extra strength.")
				: string.Concat("Password strength: ", strengthLabel, " (", score.ToString(CultureInfo.InvariantCulture), "/", PasswordStrengthMaximumScore.ToString(CultureInfo.InvariantCulture), "). Meets all required rules and includes both space and symbol.");
		return new(score: score, hasMinimumLength: hasMinimumLength, hasLowercase: hasLowercase, hasUppercase: hasUppercase, hasDigit: hasDigit, summaryText: summaryText, displayColor: displayColor);
	}

	private static string FormatPasswordRuleList(List<string> items) => items.Count switch
	{
		0 => "nothing",
		1 => items[0],
		2 => string.Concat(items[0], " and ", items[1]),
		_ => string.Concat(string.Join(", ", items.Take(items.Count - 1)), ", and ", items[^1])
	};

	internal sealed class PasswordStrengthEvaluation(int score, bool hasMinimumLength, bool hasLowercase, bool hasUppercase, bool hasDigit, string summaryText, Color displayColor)
	{
		internal int Score => score;
		internal bool HasMinimumLength => hasMinimumLength;
		internal bool HasLowercase => hasLowercase;
		internal bool HasUppercase => hasUppercase;
		internal bool HasDigit => hasDigit;
		internal string SummaryText => summaryText;
		internal Color DisplayColor => displayColor;
	}
}

/// <summary>
/// UI building blocks shared by the Tokens section and the Silos section.
/// </summary>
internal static class SecureVaultDialogs
{
	internal const int LongVaultHoldDurationMilliseconds = 5000;
	internal const int ShortVaultHoldDurationMilliseconds = 3000;
	private const double DestructiveHoldButtonSize = 144D;
	private const double DestructiveHoldRingSize = 168D;
	private const double DestructiveHoldRingRadius = 76D;
	private static readonly Color DestructiveHoldGreen = Color.FromArgb(255, 18, 160, 78);
	private static readonly Color DestructiveHoldLime = Color.FromArgb(255, 84, 214, 96);
	private static readonly Color DestructiveHoldYellow = Color.FromArgb(255, 245, 208, 66);
	private static readonly Color DestructiveHoldOrange = Color.FromArgb(255, 245, 128, 32);
	private static readonly Color DestructiveHoldPink = Color.FromArgb(255, 236, 72, 153);
	private static readonly Color DestructiveHoldRed = Color.FromArgb(255, 220, 38, 38);
	private static readonly Color DestructiveHoldDarkRed = Color.FromArgb(255, 96, 16, 16);
	private static readonly Color DestructiveHoldBlack = Color.FromArgb(255, 0, 0, 0);

	[DynamicWindowsRuntimeCast(typeof(Style))]
	internal static Style? GetStyleOrNull(ResourceDictionary resources, string key) => resources.TryGetValue(key, out object styleResource) && styleResource is Style typedStyle ? typedStyle : null;

	internal static bool TryHandleEnterKey(KeyRoutedEventArgs args, Action action)
	{
		if (args.Key != VirtualKey.Enter)
			return false;

		args.Handled = true;
		action();
		return true;
	}

	internal static StackPanel CreateIconTextContent(string glyph, string text)
	{
		StackPanel contentPanel = new()
		{
			Orientation = Orientation.Horizontal,
			Spacing = 8D
		};
		contentPanel.Children.Add(new FontIcon
		{
			Glyph = glyph,
			FontSize = 16D
		});
		contentPanel.Children.Add(new TextBlock
		{
			Text = text,
			VerticalAlignment = VerticalAlignment.Center
		});
		return contentPanel;
	}

	/// <summary>
	/// Opens a separate confirmation dialog for destructive actions so it is not affected by the lifecycle of the flyout or menu that triggered it.
	/// </summary>
	/// <param name="titleStyle">Style of the title text block. Callers pass the style they resolve from their own resources.</param>
	internal static void ShowDestructiveHoldConfirmationDialog(string titleText, string warningText, int holdDurationMilliseconds, Action confirmedAction, Style? titleStyle)
	{
		_ = Atlas.AppDispatcher.TryEnqueue(async () =>
		{
			ContentDialogV2? confirmationDialogLocal = null;
			void wrappedConfirmedAction()
			{
				confirmationDialogLocal?.Hide();
				confirmedAction();
			}
			using ContentDialogV2 confirmationDialog = new()
			{
				Content = CreateDestructiveHoldConfirmationContent(titleText, warningText, holdDurationMilliseconds, wrappedConfirmedAction, titleStyle),
				CloseButtonText = "Cancel",
				DefaultButton = ContentDialogButton.Close
			};
			confirmationDialogLocal = confirmationDialog;
			_ = await confirmationDialog.ShowAsync();
		});
	}

	/// <summary>
	/// Creates the reusable destructive confirmation surface used by delete, clear all, and removal actions.
	/// The action is intentionally gated behind a continuous press and hold gesture.
	/// </summary>
	internal static Grid CreateDestructiveHoldConfirmationContent(string titleText, string warningTextValue, int holdDurationMilliseconds, Action confirmedAction, Style? titleStyle)
	{
		Grid root = new()
		{
			Width = 360D,
			Padding = new Thickness(0D, 4D, 0D, 0D),
			RowSpacing = 14D
		};
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

		TextBlock titleBlock = new()
		{
			Text = titleText,
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = titleStyle
		};
		Grid.SetRow(titleBlock, 0);
		root.Children.Add(titleBlock);

		TextBlock warningText = new()
		{
			Text = warningTextValue,
			TextWrapping = TextWrapping.WrapWholeWords
		};
		Grid.SetRow(warningText, 1);
		root.Children.Add(warningText);

		Grid holdSurface = new()
		{
			Width = DestructiveHoldRingSize,
			Height = DestructiveHoldRingSize,
			HorizontalAlignment = HorizontalAlignment.Center
		};
		Grid.SetRow(holdSurface, 2);
		root.Children.Add(holdSurface);

		Microsoft.UI.Xaml.Shapes.Ellipse trackRing = new()
		{
			Width = DestructiveHoldRingSize,
			Height = DestructiveHoldRingSize,
			Stroke = new SolidColorBrush(Color.FromArgb(70, 120, 120, 120)),
			StrokeThickness = 8D
		};
		holdSurface.Children.Add(trackRing);

		SolidColorBrush progressBrush = new(DestructiveHoldGreen);
		Microsoft.UI.Xaml.Shapes.Path progressPath = new()
		{
			Width = DestructiveHoldRingSize,
			Height = DestructiveHoldRingSize,
			Stroke = progressBrush,
			StrokeThickness = 8D,
			StrokeStartLineCap = PenLineCap.Round,
			StrokeEndLineCap = PenLineCap.Round,
			Opacity = 0D
		};
		double destructiveHoldCenter = DestructiveHoldRingSize / 2D;
		Point destructiveHoldStartPoint = new(destructiveHoldCenter, destructiveHoldCenter - DestructiveHoldRingRadius);
		ArcSegment progressArcSegment = new()
		{
			Point = destructiveHoldStartPoint,
			Size = new Size(DestructiveHoldRingRadius, DestructiveHoldRingRadius),
			SweepDirection = SweepDirection.Clockwise
		};
		PathFigure progressPathFigure = new()
		{
			StartPoint = destructiveHoldStartPoint,
			IsClosed = false
		};
		progressPathFigure.Segments.Add(progressArcSegment);
		PathGeometry progressPathGeometry = new();
		progressPathGeometry.Figures.Add(progressPathFigure);
		progressPath.Data = progressPathGeometry;
		holdSurface.Children.Add(progressPath);

		Button holdButton = new()
		{
			Width = DestructiveHoldButtonSize,
			Height = DestructiveHoldButtonSize,
			HorizontalAlignment = HorizontalAlignment.Center,
			VerticalAlignment = VerticalAlignment.Center,
			Content = "Hold to confirm",
			CornerRadius = new CornerRadius(DestructiveHoldButtonSize / 2D),
			BorderThickness = new Thickness(1D)
		};
		ToolTipService.SetToolTip(holdButton, string.Concat("Press and hold for ", (holdDurationMilliseconds / 1000D).ToString("0.#", CultureInfo.InvariantCulture), " seconds to confirm"));
		holdSurface.Children.Add(holdButton);

		TextBlock progressText = new()
		{
			HorizontalAlignment = HorizontalAlignment.Center,
			Text = "Release to cancel",
			TextWrapping = TextWrapping.WrapWholeWords
		};
		Grid.SetRow(progressText, 3);
		root.Children.Add(progressText);

		Microsoft.UI.Dispatching.DispatcherQueueTimer holdTimer = Atlas.AppDispatcher.CreateTimer();
		holdTimer.Interval = TimeSpan.FromMilliseconds(16D);
		DateTimeOffset holdStartTime = DateTimeOffset.MinValue;
		bool isHolding = false;
		bool isCompleted = false;
		int lastDisplayedPercent = -1;

		void ResetHoldVisuals()
		{
			holdTimer.Stop();
			isHolding = false;
			UpdateDestructiveHoldProgress(progressPath, progressArcSegment, progressBrush, progressText, 0D, ref lastDisplayedPercent);
		}

		void CompleteHold()
		{
			if (isCompleted)
				return;

			isCompleted = true;
			holdTimer.Stop();
			UpdateDestructiveHoldProgress(progressPath, progressArcSegment, progressBrush, progressText, 1D, ref lastDisplayedPercent);
			confirmedAction();
		}

		holdTimer.Tick += (sender, args) =>
		{
			if (!isHolding || isCompleted)
				return;

			double elapsedMilliseconds = (DateTimeOffset.UtcNow - holdStartTime).TotalMilliseconds;
			double progress = Math.Clamp(elapsedMilliseconds / holdDurationMilliseconds, 0D, 1D);
			UpdateDestructiveHoldProgress(progressPath, progressArcSegment, progressBrush, progressText, progress, ref lastDisplayedPercent);

			if (progress >= 1D)
				CompleteHold();
		};

		// ButtonBase handles pointer events internally, so AddHandler with handledEventsToo is required
		// to reliably receive the press and release gestures for this destructive hold action.
		PointerEventHandler pointerPressedHandler = (sender, args) =>
		{
			if (isCompleted)
				return;

			args.Handled = true;
			isHolding = true;
			holdStartTime = DateTimeOffset.UtcNow;
			_ = holdButton.CapturePointer(args.Pointer);
			UpdateDestructiveHoldProgress(progressPath, progressArcSegment, progressBrush, progressText, 0D, ref lastDisplayedPercent);
			holdTimer.Start();
		};
		PointerEventHandler pointerReleasedHandler = (sender, args) =>
		{
			args.Handled = true;
			if (!isCompleted)
				ResetHoldVisuals();
		};
		PointerEventHandler pointerCanceledHandler = (sender, args) =>
		{
			if (!isCompleted)
				ResetHoldVisuals();
		};
		holdButton.AddHandler(UIElement.PointerPressedEvent, pointerPressedHandler, true);
		holdButton.AddHandler(UIElement.PointerReleasedEvent, pointerReleasedHandler, true);
		holdButton.AddHandler(UIElement.PointerCanceledEvent, pointerCanceledHandler, true);
		holdButton.AddHandler(UIElement.PointerCaptureLostEvent, pointerCanceledHandler, true);
		root.Unloaded += (sender, args) => holdTimer.Stop();

		return root;
	}

	private static void UpdateDestructiveHoldProgress(Microsoft.UI.Xaml.Shapes.Path progressPath, ArcSegment progressArcSegment, SolidColorBrush progressBrush, TextBlock progressText, double progress, ref int lastDisplayedPercent)
	{
		double normalizedProgress = Math.Clamp(progress, 0D, 1D);
		double center = DestructiveHoldRingSize / 2D;
		double angle = (Math.Clamp(normalizedProgress, 0.001D, 0.9999D) * 360D) - 90D;
		double radians = angle * Math.PI / 180D;
		progressArcSegment.Point = new Point(center + (Math.Cos(radians) * DestructiveHoldRingRadius), center + (Math.Sin(radians) * DestructiveHoldRingRadius));
		progressArcSegment.IsLargeArc = normalizedProgress >= 0.5D;
		progressPath.Opacity = normalizedProgress <= 0D ? 0D : 1D;
		progressBrush.Color = GetDestructiveHoldProgressColor(normalizedProgress);
		int percent = (int)Math.Round(normalizedProgress * 100D, MidpointRounding.AwayFromZero);
		if (percent == lastDisplayedPercent)
			return;

		lastDisplayedPercent = percent;
		progressText.Text = normalizedProgress >= 1D ? "Confirmed" : string.Concat(percent.ToString(CultureInfo.InvariantCulture), "% complete. Release to cancel.");
	}

	private static Color GetDestructiveHoldProgressColor(double progress)
	{
		double normalizedProgress = SmoothStep(progress);
		if (normalizedProgress < 0.16D)
			return LerpColor(DestructiveHoldGreen, DestructiveHoldLime, SmoothStep(normalizedProgress / 0.16D));

		if (normalizedProgress < 0.32D)
			return LerpColor(DestructiveHoldLime, DestructiveHoldYellow, SmoothStep((normalizedProgress - 0.16D) / 0.16D));

		if (normalizedProgress < 0.50D)
			return LerpColor(DestructiveHoldYellow, DestructiveHoldOrange, SmoothStep((normalizedProgress - 0.32D) / 0.18D));

		if (normalizedProgress < 0.68D)
			return LerpColor(DestructiveHoldOrange, DestructiveHoldPink, SmoothStep((normalizedProgress - 0.50D) / 0.18D));

		if (normalizedProgress < 0.84D)
			return LerpColor(DestructiveHoldPink, DestructiveHoldRed, SmoothStep((normalizedProgress - 0.68D) / 0.16D));

		if (normalizedProgress < 0.96D)
			return LerpColor(DestructiveHoldRed, DestructiveHoldDarkRed, SmoothStep((normalizedProgress - 0.84D) / 0.12D));

		return LerpColor(DestructiveHoldDarkRed, DestructiveHoldBlack, SmoothStep((normalizedProgress - 0.96D) / 0.04D));
	}

	private static double SmoothStep(double value)
	{
		double clampedValue = Math.Clamp(value, 0D, 1D);
		return clampedValue * clampedValue * (3D - (2D * clampedValue));
	}

	private static Color LerpColor(Color startColor, Color endColor, double amount)
	{
		double clampedAmount = Math.Clamp(amount, 0D, 1D);
		return Color.FromArgb(255, (byte)Math.Round(startColor.R + ((endColor.R - startColor.R) * clampedAmount), MidpointRounding.AwayFromZero), (byte)Math.Round(startColor.G + ((endColor.G - startColor.G) * clampedAmount), MidpointRounding.AwayFromZero), (byte)Math.Round(startColor.B + ((endColor.B - startColor.B) * clampedAmount), MidpointRounding.AwayFromZero));
	}

	/// <summary>
	/// Shows the change password dialog with the live password strength meter.
	/// </summary>
	/// <param name="commitPasswordChange">
	/// Receives the new password as pinned UTF-8 bytes, which are cleared after it returns.
	/// Returns the success message, or null when the change did not happen and the dialog must stay open.
	/// </param>
	internal static async Task ShowChangePasswordDialogAsync(PasswordChangeDialogTexts texts, Style? captionStyle, InfoBarSettings infoBar, Func<byte[], string?> commitPasswordChange)
	{
		PasswordBox newPasswordBox = new()
		{
			Header = texts.NewPasswordHeader,
			PlaceholderText = texts.NewPasswordPlaceholder,
			PasswordRevealMode = PasswordRevealMode.Peek
		};
		PasswordBox confirmPasswordBox = new()
		{
			Header = texts.ConfirmPasswordHeader,
			PlaceholderText = "Enter the same new password again",
			PasswordRevealMode = PasswordRevealMode.Peek
		};
		TextBlock passwordStrengthTextBlock = new()
		{
			Text = SecureVaultPasswordPolicy.GetDefaultPasswordStrengthText(),
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = captionStyle
		};
		ProgressBar passwordStrengthBar = new()
		{
			Minimum = 0D,
			Maximum = SecureVaultPasswordPolicy.PasswordStrengthMaximumScore,
			Value = 0D,
			Foreground = new SolidColorBrush(SecureVaultPasswordPolicy.PasswordStrengthNeutralColor)
		};

		StackPanel contentPanel = new()
		{
			Width = 380D,
			Padding = new Thickness(12D),
			Spacing = 10D
		};
		contentPanel.Children.Add(passwordStrengthTextBlock);
		contentPanel.Children.Add(passwordStrengthBar);
		contentPanel.Children.Add(newPasswordBox);
		contentPanel.Children.Add(confirmPasswordBox);

		using ContentDialogV2 changePasswordDialog = new()
		{
			Title = texts.Title,
			Content = contentPanel,
			PrimaryButtonText = "Change my password",
			CloseButtonText = "Close",
			DefaultButton = ContentDialogButton.Primary
		};
		void RefreshPasswordStrengthMeter() => SecureVaultPasswordPolicy.UpdatePasswordStrengthPresentation(passwordStrengthBar, passwordStrengthTextBlock, newPasswordBox.Password.AsSpan());

		void CommitPasswordChange()
		{
			ReadOnlySpan<char> password = newPasswordBox.Password.AsSpan();
			ReadOnlySpan<char> confirmationPassword = confirmPasswordBox.Password.AsSpan();
			if (!SecureVaultPasswordPolicy.TryValidatePasswordPair(password, confirmationPassword, message => infoBar.WriteWarning(message), texts.SubjectName))
				return;

			byte[] passwordBytes = SecureVaultCryptography.EncodePasswordToPinnedUtf8(password);
			try
			{
				string? successMessage = commitPasswordChange(passwordBytes);
				if (successMessage is null)
					return;

				newPasswordBox.Password = string.Empty;
				confirmPasswordBox.Password = string.Empty;
				RefreshPasswordStrengthMeter();
				changePasswordDialog.Hide();
				infoBar.WriteSuccess(successMessage);
			}
			catch (Exception ex)
			{
				infoBar.WriteError(ex);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(passwordBytes);
			}
		}
		newPasswordBox.PasswordChanged += (sender, args) => RefreshPasswordStrengthMeter();
		newPasswordBox.KeyDown += (sender, args) => _ = TryHandleEnterKey(args, () => CommitPasswordChange());
		confirmPasswordBox.KeyDown += (sender, args) => _ = TryHandleEnterKey(args, () => CommitPasswordChange());
		changePasswordDialog.PrimaryButtonClick += (sender, args) => CommitPasswordChange();
		RefreshPasswordStrengthMeter();
		changePasswordDialog.Opened += (sender, args) => _ = newPasswordBox.Focus(FocusState.Programmatic);
		_ = await changePasswordDialog.ShowAsync();
	}
}

/// <summary>
/// The texts of the change password dialog, so each section can describe what the password protects.
/// </summary>
internal sealed class PasswordChangeDialogTexts(string title, string newPasswordHeader, string newPasswordPlaceholder, string confirmPasswordHeader, string subjectName)
{
	internal string Title => title;
	internal string NewPasswordHeader => newPasswordHeader;
	internal string NewPasswordPlaceholder => newPasswordPlaceholder;
	internal string ConfirmPasswordHeader => confirmPasswordHeader;
	internal string SubjectName => subjectName;
}

/// <summary>
/// Everything that differs between the passkey implementations of the vault and of the silos.
/// The domains, the relying party and the format version are part of the persisted cryptographic format of each store,
/// so they must never change for an existing profile, otherwise its registered passkeys could no longer unlock it.
/// </summary>
internal sealed class PasskeyProfile(
	string relyingPartyId,
	string relyingPartyName,
	int formatVersion,
	string wrappingKeyDomain,
	string keyWrapAssociatedDataDomain,
	string metadataKeyDomain,
	string metadataAssociatedDataDomain,
	string prfSaltDomain,
	string accountNamePrefix,
	string subjectName,
	string dialogTitle,
	int maxPasskeys)
{
	internal string RelyingPartyId => relyingPartyId;
	internal string RelyingPartyName => relyingPartyName;
	internal int FormatVersion => formatVersion;
	internal string WrappingKeyDomain => wrappingKeyDomain;
	internal string KeyWrapAssociatedDataDomain => keyWrapAssociatedDataDomain;
	internal string MetadataKeyDomain => metadataKeyDomain;
	internal string MetadataAssociatedDataDomain => metadataAssociatedDataDomain;
	internal string PrfSaltDomain => prfSaltDomain;

	// Prefix of the account name that passkey providers display, for example "Secure Vault ".
	internal string AccountNamePrefix => accountNamePrefix;

	// What the passkeys unlock, used in the user facing messages. For example "vault" or "silo".
	internal string SubjectName => subjectName;
	internal string DialogTitle => dialogTitle;
	internal int MaxPasskeys => maxPasskeys;

	internal string PasskeysNotSupportedMessage => string.Concat("This version of Windows can't use passkeys for the ", subjectName, ". Passkey unlock needs the WebAuthn PRF support of an up-to-date Windows 11.");
	internal string PasskeySetupInterruptedMessage => string.Concat("Passkey setup was interrupted because the passkeys dialog was closed or the ", subjectName, " was locked, so the passkey was not added.");
	internal string IncorrectPasswordForPasskeyMessage => string.Concat("The ", subjectName, " password is incorrect, so the passkey was not added.");
	internal string PrfNotSupportedMessage => string.Concat("The passkey provider did not return the PRF secret that is needed to encrypt the ", subjectName, " key, so this passkey can't unlock the ", subjectName, ". Use Windows Hello on an up-to-date Windows 11 or a FIDO2 security key that supports the WebAuthn PRF extension.");
	internal string MaximumPasskeysMessage => string.Concat("This ", subjectName, " already has the maximum of ", maxPasskeys.ToString(CultureInfo.InvariantCulture), " passkeys. Remove one before adding another.");
}

/// <summary>
/// A store whose data key can be unlocked by passkeys, such as the TOTP vault or an encrypted silo.
/// The shared passkey implementations only talk to the store through this interface.
/// </summary>
internal interface IPasskeyStoreHost
{
	PasskeyProfile PasskeyProfile { get; }
	PasskeyCeremonyTracker PasskeyCeremony { get; }
	bool IsPasskeyOperationInProgress { get; set; }

	/// <summary>
	/// Whether the store with this ID is still unlocked and its data key is loaded.
	/// </summary>
	bool IsStoreStillUnlocked(string storeId);

	/// <summary>
	/// Reads the passkey entries of the store. Throws when the store on disk is no longer the store with this ID.
	/// </summary>
	List<TotpVaultPasskeyRecord> ReadPasskeyRecords(string storeId);

	/// <summary>
	/// Replaces the passkey entries of the store on disk.
	/// </summary>
	void WritePasskeyRecords(string storeId, List<TotpVaultPasskeyRecord> records);

	/// <summary>
	/// Returns the data key unwrapped with the password, or null when the password is wrong. The caller must clear the returned key.
	/// </summary>
	byte[]? TryUnwrapDataKeyWithPassword(string storeId, byte[] passwordBytes);

	/// <summary>
	/// Runs <paramref name="action"/> with the unprotected data key of the unlocked store.
	/// The key must not be stored or used after the action returns.
	/// </summary>
	T UseDataKey<T>(Func<byte[], T> action);

	/// <summary>
	/// Shows the result of a passkey change on the main surface of the section.
	/// </summary>
	void ReportPasskeySuccess(string message);

	/// <summary>
	/// Shows a passkey status message when the passkey dialog was already closed.
	/// </summary>
	void ReportPasskeyStatusFallback(InfoBarSeverity severity, string message);
}

/// <summary>
/// Tracks the Windows Security passkey prompt that belongs to one section, so the section can close it when its state is torn down.
/// </summary>
internal sealed class PasskeyCeremonyTracker
{
	private Guid activePasskeyCancellationId;
	private bool isPasskeyCeremonyActive;
	private bool passkeyCeremonyCancelledByApp;

	// Environment.TickCount64 when a passkey prompt last opened or closed, or -1 when there was none.
	private long passkeyCeremonyActivityTicks = -1L;

	internal Guid Begin()
	{
		Guid cancellationId = WebAuthnInterop.CreateWebAuthnCancellationId();
		activePasskeyCancellationId = cancellationId;
		isPasskeyCeremonyActive = true;
		passkeyCeremonyCancelledByApp = false;
		passkeyCeremonyActivityTicks = Environment.TickCount64;
		return cancellationId;
	}

	/// <summary>
	/// Returns true when the app itself cancelled the ceremony, for example because the store was locked or the dialog was closed.
	/// </summary>
	internal bool End()
	{
		bool cancelledByApp = passkeyCeremonyCancelledByApp;
		activePasskeyCancellationId = Guid.Empty;
		isPasskeyCeremonyActive = false;
		passkeyCeremonyCancelledByApp = false;
		passkeyCeremonyActivityTicks = Environment.TickCount64;
		return cancelledByApp;
	}

	internal void Cancel()
	{
		if (!isPasskeyCeremonyActive)
			return;

		passkeyCeremonyCancelledByApp = true;
		_ = WebAuthnInterop.CancelWebAuthnOperation(activePasskeyCancellationId);
	}

	/// <summary>
	/// Time spent in a Windows Security passkey prompt counts as activity for auto-lock, because the user may be using a phone
	/// or a security key without touching this PC. It is bounded by the prompt's time limit, and inactivity is measured
	/// from when the prompt closed.
	/// </summary>
	internal bool IsWithinActivityWindow(uint idleTimeoutMilliseconds)
	{
		if (passkeyCeremonyActivityTicks < 0L)
			return false;

		long elapsedMilliseconds = Environment.TickCount64 - passkeyCeremonyActivityTicks;
		return elapsedMilliseconds < (isPasskeyCeremonyActive ? SecureVaultPasskeys.PasskeyCeremonyTimeoutMilliseconds : idleTimeoutMilliseconds);
	}
}

/// <summary>
/// The passkey cryptography and the passkey ceremonies shared by the vault and the silos.
/// </summary>
internal static class SecureVaultPasskeys
{
	// How passkey unlock keeps the store encryption intact:
	// - The store data key never changes. Each registered passkey adds one more AES-256-GCM wrap of that same key next to
	//   the existing password wrap, so the password keeps working and no data is re-encrypted.
	// - The wrapping key is derived with HKDF-SHA3-512 from the 32-byte WebAuthn PRF (CTAP2 hmac-secret) output.
	//   That secret is computed inside the authenticator after user verification, is never stored and is only held in pinned memory briefly.
	// - Every wrap and every encrypted metadata blob is bound with SHA3-512 associated data to the store ID and to the exact credential ID.
	// - Passkey names and creation details are encrypted with a separate key derived from the store data key.

	// Edge browser's Password Manager currently supports PRF on creation but not during authentication so it cannot be used: https://webauthn-passkeys-prf-demo.explore.corbado.com/

	internal const int MaxPasskeyNameLength = 64;
	private const int MaxPasskeyCredentialIdSizeInBytes = 1023;
	private const int MaxPasskeyMetadataSizeInBytes = 1024;
	internal const int PasskeyUserIdSizeInBytes = 32;
	private const int PasskeyChallengeSizeInBytes = 32;
	private const int PasskeyMetadataFormatVersion = 1;
	internal const uint PasskeyCeremonyTimeoutMilliseconds = 180_000U;
	private const long MaxUnixTimeSeconds = 253_402_300_799L;

	/// <summary>
	/// Decodes the usable passkey entries: well-formed, unique and at most <paramref name="maxPasskeys"/>.
	/// </summary>
	internal static List<DecodedPasskeyRecord> DecodePasskeyRecords(List<TotpVaultPasskeyRecord> records, int maxPasskeys)
	{
		List<DecodedPasskeyRecord> decodedRecords = new(Math.Min(records.Count, maxPasskeys));
		foreach (TotpVaultPasskeyRecord? record in CollectionsMarshal.AsSpan(records))
		{
			if (decodedRecords.Count >= maxPasskeys)
				break;

			DecodedPasskeyRecord? decodedRecord = DecodePasskeyRecord(record);
			if (decodedRecord is not null && FindDecodedPasskeyRecord(decodedRecords, decodedRecord.CredentialId.Span) is null)
				decodedRecords.Add(decodedRecord);
		}

		return decodedRecords;
	}

	internal static DecodedPasskeyRecord? DecodePasskeyRecord(TotpVaultPasskeyRecord? record)
	{
		if (record is null)
			return null;

		byte[]? credentialId = SecureVaultCryptography.DecodeBase64Field(record.CredentialId, 1, MaxPasskeyCredentialIdSizeInBytes);
		byte[]? wrapNonce = SecureVaultCryptography.DecodeBase64Field(record.WrapNonce, SecureVaultCryptography.AesGcmNonceSizeInBytes, SecureVaultCryptography.AesGcmNonceSizeInBytes);
		byte[]? wrapTag = SecureVaultCryptography.DecodeBase64Field(record.WrapTag, SecureVaultCryptography.AesGcmTagSizeInBytes, SecureVaultCryptography.AesGcmTagSizeInBytes);
		byte[]? wrappedVaultKey = SecureVaultCryptography.DecodeBase64Field(record.WrappedVaultKey, SecureVaultCryptography.AesKeySizeInBytes, SecureVaultCryptography.AesKeySizeInBytes);
		byte[]? metadataNonce = SecureVaultCryptography.DecodeBase64Field(record.MetadataNonce, SecureVaultCryptography.AesGcmNonceSizeInBytes, SecureVaultCryptography.AesGcmNonceSizeInBytes);
		byte[]? metadataTag = SecureVaultCryptography.DecodeBase64Field(record.MetadataTag, SecureVaultCryptography.AesGcmTagSizeInBytes, SecureVaultCryptography.AesGcmTagSizeInBytes);
		byte[]? metadataCiphertext = SecureVaultCryptography.DecodeBase64Field(record.MetadataCiphertext, 1, MaxPasskeyMetadataSizeInBytes);
		if (credentialId is null || wrapNonce is null || wrapTag is null || wrappedVaultKey is null || metadataNonce is null || metadataTag is null || metadataCiphertext is null)
			return null;

		return new(credentialId, wrapNonce, wrapTag, wrappedVaultKey, metadataNonce, metadataTag, metadataCiphertext);
	}

	internal static DecodedPasskeyRecord? FindDecodedPasskeyRecord(List<DecodedPasskeyRecord> records, ReadOnlySpan<byte> credentialId)
	{
		foreach (DecodedPasskeyRecord record in CollectionsMarshal.AsSpan(records))
		{
			if (record.CredentialId.Span.SequenceEqual(credentialId))
				return record;
		}

		return null;
	}

	internal static List<ReadOnlyMemory<byte>> GetPasskeyCredentialIds(List<DecodedPasskeyRecord> records)
	{
		List<ReadOnlyMemory<byte>> credentialIds = new(records.Count);
		foreach (DecodedPasskeyRecord record in CollectionsMarshal.AsSpan(records))
			credentialIds.Add(record.CredentialId);
		return credentialIds;
	}

	internal static int FindPasskeyRecordIndex(List<TotpVaultPasskeyRecord> records, string? storageKey)
	{
		for (int index = 0; index < records.Count; index++)
		{
			TotpVaultPasskeyRecord? record = records[index];
			if (string.Equals(record?.CredentialId, storageKey, StringComparison.Ordinal))
				return index;
		}

		return -1;
	}

	internal static string NormalizePasskeyName(string? requestedName, string fallbackName)
	{
		if (string.IsNullOrWhiteSpace(requestedName))
			return fallbackName;

		StringBuilder nameBuilder = new(Math.Min(requestedName.Length, MaxPasskeyNameLength));
		foreach (char character in requestedName.Trim())
		{
			if (nameBuilder.Length >= MaxPasskeyNameLength)
				break;
			_ = nameBuilder.Append(char.IsControl(character) ? ' ' : character);
		}

		// Never keep half of a surrogate pair after truncation.
		if (nameBuilder.Length > 0 && char.IsHighSurrogate(nameBuilder[^1]))
			nameBuilder.Length--;

		string normalizedName = nameBuilder.ToString().Trim();
		return normalizedName.Length == 0 ? fallbackName : normalizedName;
	}

	/// <summary>
	/// The account name shown by passkey providers. The short fingerprint tells passkeys of different stores apart.
	/// </summary>
	internal static string GetPasskeyAccountName(PasskeyProfile profile, string storeId)
	{
		Span<byte> storeIdHash = stackalloc byte[SHA256.HashSizeInBytes];
		_ = SHA256.HashData(Encoding.UTF8.GetBytes(storeId), storeIdHash);
		return string.Concat(profile.AccountNamePrefix, Convert.ToHexString(storeIdHash[..4]));
	}

	internal static string FormatPasskeyDetails(PasskeyMetadata metadata)
	{
		string createdText = metadata.CreatedUnixSeconds is > 0L and <= MaxUnixTimeSeconds
			? DateTimeOffset.FromUnixTimeSeconds(metadata.CreatedUnixSeconds).ToLocalTime().ToString("g", CultureInfo.CurrentCulture)
			: "an unknown date";
		return string.Concat("Added ", createdText, " | ", GetPasskeyTransportDescription(metadata.Transport));
	}

	internal static string GetPasskeyTransportDescription(uint transport)
	{
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_HYBRID) != 0U)
			return "Phone or tablet";
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_INTERNAL) != 0U)
			return "Windows Hello";
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_USB) != 0U)
			return "USB security key";
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_NFC) != 0U)
			return "NFC security key";
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_BLE) != 0U)
			return "Bluetooth security key";
		if ((transport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_SMART_CARD) != 0U)
			return "Smart card";
		return "Passkey";
	}

	/// <summary>
	/// The PRF input is public and specific to this store, so one passkey produces unrelated secrets for different stores.
	/// Windows additionally hashes it with the "WebAuthn PRF" context string before it reaches the authenticator.
	/// </summary>
	internal static byte[] CreatePasskeyPrfSalt(PasskeyProfile profile, string storeId)
	{
		int domainByteCount = Encoding.UTF8.GetByteCount(profile.PrfSaltDomain);
		int storeIdByteCount = Encoding.UTF8.GetByteCount(storeId);
		byte[] metadata = new byte[SecureVaultCryptography.GetLengthPrefixedFieldSize(domainByteCount) + sizeof(int) + SecureVaultCryptography.GetLengthPrefixedFieldSize(storeIdByteCount)];
		int offset = 0;
		SecureVaultCryptography.WriteLengthPrefixedUtf8(metadata, ref offset, profile.PrfSaltDomain, domainByteCount);
		SecureVaultCryptography.WriteInt32LittleEndian(metadata, ref offset, profile.FormatVersion);
		SecureVaultCryptography.WriteLengthPrefixedUtf8(metadata, ref offset, storeId, storeIdByteCount);
		if (offset != metadata.Length)
			throw new CryptographicException("The vault passkey PRF input was not written completely.");
		return SHA3_256.HashData(metadata);
	}

	/// <summary>
	/// Hashes the purpose, the store ID and the credential ID (plus the nonce, when present) into one value used as HKDF info
	/// or AES-GCM associated data, so a wrap or metadata blob only decrypts for this store and this exact passkey.
	/// </summary>
	private static byte[] CreatePasskeyBindingHash(PasskeyProfile profile, string domain, string storeId, ReadOnlySpan<byte> credentialId, ReadOnlySpan<byte> nonce)
	{
		int domainByteCount = Encoding.UTF8.GetByteCount(domain);
		int storeIdByteCount = Encoding.UTF8.GetByteCount(storeId);
		int metadataLength = SecureVaultCryptography.GetLengthPrefixedFieldSize(domainByteCount) + (sizeof(int) * 4) + SecureVaultCryptography.GetLengthPrefixedFieldSize(storeIdByteCount) + SecureVaultCryptography.GetLengthPrefixedFieldSize(credentialId.Length) + SecureVaultCryptography.GetLengthPrefixedFieldSize(nonce.Length);
		byte[] metadata = new byte[metadataLength];
		int offset = 0;
		SecureVaultCryptography.WriteLengthPrefixedUtf8(metadata, ref offset, domain, domainByteCount);
		SecureVaultCryptography.WriteInt32LittleEndian(metadata, ref offset, profile.FormatVersion);
		SecureVaultCryptography.WriteInt32LittleEndian(metadata, ref offset, SecureVaultCryptography.AesKeySizeInBytes);
		SecureVaultCryptography.WriteInt32LittleEndian(metadata, ref offset, SecureVaultCryptography.AesGcmNonceSizeInBytes);
		SecureVaultCryptography.WriteInt32LittleEndian(metadata, ref offset, SecureVaultCryptography.AesGcmTagSizeInBytes);
		SecureVaultCryptography.WriteLengthPrefixedUtf8(metadata, ref offset, storeId, storeIdByteCount);
		SecureVaultCryptography.WriteLengthPrefixedBytes(metadata, ref offset, credentialId);
		SecureVaultCryptography.WriteLengthPrefixedBytes(metadata, ref offset, nonce);
		if (offset != metadata.Length)
			throw new CryptographicException("The vault passkey binding metadata was not written completely.");
		try
		{
			return SHA3_512.HashData(metadata);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(metadata);
		}
	}

	private static byte[] DerivePasskeyWrappingKey(PasskeyProfile profile, ReadOnlySpan<byte> prfOutput, string storeId, ReadOnlySpan<byte> credentialId)
	{
		if (prfOutput.Length != WebAuthnInterop.WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH)
			throw new CryptographicException("The passkey PRF output has an unexpected length.");

		byte[] info = CreatePasskeyBindingHash(profile, profile.WrappingKeyDomain, storeId, credentialId, []);
		byte[] wrappingKey = SecureVaultCryptography.CreatePinnedByteArray(SecureVaultCryptography.AesKeySizeInBytes);
		try
		{
			HKDF.DeriveKey(HashAlgorithmName.SHA3_512, prfOutput, wrappingKey, [], info);
			return wrappingKey;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(wrappingKey);
			throw;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(info);
		}
	}

	/// <summary>
	/// Derives the key that encrypts the passkey names and details of the unlocked store.
	/// </summary>
	internal static byte[] DeriveCurrentPasskeyMetadataKey(IPasskeyStoreHost host, string storeId) =>
		host.UseDataKey(dataKey => SecureVaultCryptography.DerivePurposeKey(dataKey, host.PasskeyProfile.MetadataKeyDomain, storeId, host.PasskeyProfile.FormatVersion));

	/// <summary>
	/// Creates the store entry of a confirmed passkey and proves that it round-trips before it is written to disk.
	/// The caller must pass the unprotected store data key and protect it again afterwards.
	/// </summary>
	internal static TotpVaultPasskeyRecord CreatePasskeyRecord(PasskeyProfile profile, byte[] dataKey, string storeId, ReadOnlySpan<byte> credentialId, ReadOnlySpan<byte> prfOutput, PasskeyMetadata metadata)
	{
		byte[] wrapNonce = new byte[SecureVaultCryptography.AesGcmNonceSizeInBytes];
		byte[] wrapTag = new byte[SecureVaultCryptography.AesGcmTagSizeInBytes];
		byte[] wrappedVaultKey = new byte[SecureVaultCryptography.AesKeySizeInBytes];
		byte[]? wrappingKey = null;
		byte[]? metadataKey = null;
		RandomNumberGenerator.Fill(wrapNonce);
		try
		{
			if (dataKey.Length != SecureVaultCryptography.AesKeySizeInBytes)
				throw new CryptographicException("The vault data key has an unexpected length.");

			wrappingKey = DerivePasskeyWrappingKey(profile, prfOutput, storeId, credentialId);
			byte[] associatedDataHash = CreatePasskeyBindingHash(profile, profile.KeyWrapAssociatedDataDomain, storeId, credentialId, wrapNonce);
			try
			{
				using AesGcm aesGcm = new(wrappingKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
				aesGcm.Encrypt(wrapNonce, dataKey, wrappedVaultKey, wrapTag, associatedDataHash);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(associatedDataHash);
			}
			metadataKey = SecureVaultCryptography.DerivePurposeKey(dataKey, profile.MetadataKeyDomain, storeId, profile.FormatVersion);
			TotpVaultEncryptedRecord encryptedMetadata = EncryptPasskeyMetadata(profile, metadataKey, storeId, credentialId, metadata);
			TotpVaultPasskeyRecord passkeyRecord = new(
				credentialId: Convert.ToBase64String(credentialId),
				wrapNonce: Convert.ToBase64String(wrapNonce),
				wrapTag: Convert.ToBase64String(wrapTag),
				wrappedVaultKey: Convert.ToBase64String(wrappedVaultKey),
				metadataNonce: encryptedMetadata.Nonce,
				metadataTag: encryptedMetadata.Tag,
				metadataCiphertext: encryptedMetadata.Ciphertext);
			VerifyPasskeyRecordRoundTrip(profile, passkeyRecord, dataKey, metadataKey, storeId, prfOutput);
			return passkeyRecord;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(wrapNonce);
			CryptographicOperations.ZeroMemory(wrapTag);
			CryptographicOperations.ZeroMemory(wrappedVaultKey);
			if (wrappingKey is not null)
				CryptographicOperations.ZeroMemory(wrappingKey);
			if (metadataKey is not null)
				CryptographicOperations.ZeroMemory(metadataKey);
		}
	}

	private static void VerifyPasskeyRecordRoundTrip(PasskeyProfile profile, TotpVaultPasskeyRecord passkeyRecord, byte[] dataKey, byte[] metadataKey, string storeId, ReadOnlySpan<byte> prfOutput)
	{
		DecodedPasskeyRecord decodedRecord = DecodePasskeyRecord(passkeyRecord) ?? throw new CryptographicException("The new passkey entry could not be decoded.");
		if (DecryptPasskeyMetadata(profile, decodedRecord, metadataKey, storeId) is null)
			throw new CryptographicException("The new passkey entry metadata could not be verified.");

		byte[] unwrappedDataKey = UnwrapDataKeyWithPasskey(profile, decodedRecord, storeId, prfOutput);
		try
		{
			if (!CryptographicOperations.FixedTimeEquals(unwrappedDataKey, dataKey))
				throw new CryptographicException("The new passkey entry did not unwrap the vault data key.");
		}
		finally
		{
			CryptographicOperations.ZeroMemory(unwrappedDataKey);
		}
	}

	internal static byte[] UnwrapDataKeyWithPasskey(PasskeyProfile profile, DecodedPasskeyRecord passkeyRecord, string storeId, ReadOnlySpan<byte> prfOutput)
	{
		byte[] dataKey = SecureVaultCryptography.CreatePinnedByteArray(SecureVaultCryptography.AesKeySizeInBytes);
		byte[]? wrappingKey = null;
		byte[]? associatedDataHash = null;
		try
		{
			wrappingKey = DerivePasskeyWrappingKey(profile, prfOutput, storeId, passkeyRecord.CredentialId.Span);
			associatedDataHash = CreatePasskeyBindingHash(profile, profile.KeyWrapAssociatedDataDomain, storeId, passkeyRecord.CredentialId.Span, passkeyRecord.WrapNonce.Span);
			using AesGcm aesGcm = new(wrappingKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
			aesGcm.Decrypt(passkeyRecord.WrapNonce.Span, passkeyRecord.WrappedVaultKey.Span, passkeyRecord.WrapTag.Span, dataKey, associatedDataHash);
			return dataKey;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(dataKey);
			throw;
		}
		finally
		{
			if (wrappingKey is not null)
				CryptographicOperations.ZeroMemory(wrappingKey);
			if (associatedDataHash is not null)
				CryptographicOperations.ZeroMemory(associatedDataHash);
		}
	}

	internal static TotpVaultEncryptedRecord EncryptPasskeyMetadata(PasskeyProfile profile, byte[] metadataKey, string storeId, ReadOnlySpan<byte> credentialId, PasskeyMetadata metadata)
	{
		int nameByteCount = Encoding.UTF8.GetByteCount(metadata.Name);
		int plaintextLength = checked(sizeof(int) + sizeof(long) + sizeof(uint) + SecureVaultCryptography.GetLengthPrefixedFieldSize(nameByteCount));
		if (plaintextLength > MaxPasskeyMetadataSizeInBytes)
			throw new CryptographicException("The passkey name is too long.");

		byte[] plaintext = SecureVaultCryptography.CreatePinnedByteArray(plaintextLength);
		byte[] nonce = new byte[SecureVaultCryptography.AesGcmNonceSizeInBytes];
		byte[] tag = new byte[SecureVaultCryptography.AesGcmTagSizeInBytes];
		byte[] ciphertext = new byte[plaintextLength];
		RandomNumberGenerator.Fill(nonce);
		try
		{
			int offset = 0;
			SecureVaultCryptography.WriteInt32LittleEndian(plaintext, ref offset, PasskeyMetadataFormatVersion);
			BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(offset, sizeof(long)), metadata.CreatedUnixSeconds);
			offset += sizeof(long);
			BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(offset, sizeof(uint)), metadata.Transport);
			offset += sizeof(uint);
			SecureVaultCryptography.WriteLengthPrefixedUtf8(plaintext, ref offset, metadata.Name, nameByteCount);
			if (offset != plaintext.Length)
				throw new CryptographicException("The passkey metadata was not written completely.");

			byte[] associatedDataHash = CreatePasskeyBindingHash(profile, profile.MetadataAssociatedDataDomain, storeId, credentialId, nonce);
			try
			{
				using AesGcm aesGcm = new(metadataKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
				aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedDataHash);
				return new(nonce: Convert.ToBase64String(nonce), tag: Convert.ToBase64String(tag), ciphertext: Convert.ToBase64String(ciphertext));
			}
			finally
			{
				CryptographicOperations.ZeroMemory(associatedDataHash);
			}
		}
		finally
		{
			CryptographicOperations.ZeroMemory(plaintext);
		}
	}

	/// <summary>
	/// Returns null when the metadata was modified, belongs to another store or credential, or can't be parsed.
	/// </summary>
	internal static PasskeyMetadata? DecryptPasskeyMetadata(PasskeyProfile profile, DecodedPasskeyRecord passkeyRecord, byte[] metadataKey, string storeId)
	{
		byte[] plaintext = SecureVaultCryptography.CreatePinnedByteArray(passkeyRecord.MetadataCiphertext.Length);
		byte[]? associatedDataHash = null;
		try
		{
			associatedDataHash = CreatePasskeyBindingHash(profile, profile.MetadataAssociatedDataDomain, storeId, passkeyRecord.CredentialId.Span, passkeyRecord.MetadataNonce.Span);
			using AesGcm aesGcm = new(metadataKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
			aesGcm.Decrypt(passkeyRecord.MetadataNonce.Span, passkeyRecord.MetadataCiphertext.Span, passkeyRecord.MetadataTag.Span, plaintext, associatedDataHash);
			int offset = 0;
			if (SecureVaultCryptography.ReadInt32LittleEndian(plaintext, ref offset) != PasskeyMetadataFormatVersion)
				return null;

			SecureVaultCryptography.EnsurePayloadHasAvailableBytes(plaintext, offset, sizeof(long) + sizeof(uint));
			long createdUnixSeconds = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(offset, sizeof(long)));
			offset += sizeof(long);
			uint transport = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(offset, sizeof(uint)));
			offset += sizeof(uint);
			string name = SecureVaultCryptography.ReadLengthPrefixedUtf8(plaintext, ref offset);
			if (offset != plaintext.Length || string.IsNullOrWhiteSpace(name) || name.Length > MaxPasskeyNameLength)
				return null;

			return new(name, createdUnixSeconds, transport);
		}
		catch (CryptographicException)
		{
			return null;
		}
		catch (InvalidDataException)
		{
			return null;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(plaintext);
			if (associatedDataHash is not null)
				CryptographicOperations.ZeroMemory(associatedDataHash);
		}
	}

	/// <summary>
	/// Returns a description such as passkey "YubiKey" for the passkey that unlocked the store, or null when its name can't be read.
	/// </summary>
	internal static string? TryGetPasskeyDescription(IPasskeyStoreHost host, string storeId, DecodedPasskeyRecord passkeyRecord)
	{
		try
		{
			byte[] metadataKey = DeriveCurrentPasskeyMetadataKey(host, storeId);
			try
			{
				PasskeyMetadata? metadata = DecryptPasskeyMetadata(host.PasskeyProfile, passkeyRecord, metadataKey, storeId);
				return metadata is null ? null : string.Concat("passkey \"", metadata.Name, "\"");
			}
			finally
			{
				CryptographicOperations.ZeroMemory(metadataKey);
			}
		}
		catch (Exception ex) when (ex is CryptographicException or Win32Exception or InvalidOperationException)
		{
			return null;
		}
	}

	private static byte[] CreatePasskeyClientDataJson(PasskeyProfile profile, string ceremonyType)
	{
		// There is no remote relying party to check the challenge, but every ceremony still gets a fresh random one.
		Span<byte> challenge = stackalloc byte[PasskeyChallengeSizeInBytes];
		RandomNumberGenerator.Fill(challenge);
		string clientDataJson = string.Concat("{\"type\":\"", ceremonyType, "\",\"challenge\":\"", Base64Url.EncodeToString(challenge), "\",\"origin\":\"https://", profile.RelyingPartyId, "\",\"crossOrigin\":false}");
		return Encoding.UTF8.GetBytes(clientDataJson);
	}

	/// <summary>
	/// Runs on a background thread because the Windows WebAuthn API blocks until the Windows Security prompt is finished.
	/// </summary>
	private static PasskeyCreationResult CreatePasskeyCredential(PasskeyProfile profile, IntPtr windowHandle, uint apiVersion, byte[] userId, string accountName, byte[] clientDataJson, List<ReadOnlyMemory<byte>> excludeCredentialIds, Guid cancellationId)
	{
		int hResult = WebAuthnInterop.MakeWebAuthnCredential(windowHandle, apiVersion, profile.RelyingPartyId, profile.RelyingPartyName, userId, accountName, clientDataJson, excludeCredentialIds, PasskeyCeremonyTimeoutMilliseconds, cancellationId, out byte[] credentialId, out uint usedTransport);
		return new(hResult, credentialId, usedTransport);
	}

	/// <summary>
	/// Runs on a background thread because the Windows WebAuthn API blocks until the Windows Security prompt is finished.
	/// </summary>
	private static PasskeyAssertionResult GetPasskeyAssertion(PasskeyProfile profile, IntPtr windowHandle, uint apiVersion, byte[] clientDataJson, List<ReadOnlyMemory<byte>> allowCredentialIds, byte[] prfSalt, Guid cancellationId)
	{
		int hResult = WebAuthnInterop.GetWebAuthnAssertion(windowHandle, apiVersion, profile.RelyingPartyId, clientDataJson, allowCredentialIds, prfSalt, PasskeyCeremonyTimeoutMilliseconds, cancellationId, out byte[] credentialId, out byte[]? prfOutput, out bool userVerified, out bool relyingPartyIdMatches);
		return new(hResult, credentialId, prfOutput, userVerified, relyingPartyIdMatches);
	}

	internal static string GetPasskeyCeremonyFailureMessage(PasskeyProfile profile, int hResult, bool isRegistration)
	{
		if (hResult >= 0)
			return "Windows returned an incomplete passkey response. Try again.";

		return hResult switch
		{
			WebAuthnInterop.NTE_USER_CANCELLED or WebAuthnInterop.HRESULT_ERROR_CANCELLED => "The passkey prompt was cancelled.",
			WebAuthnInterop.HRESULT_ERROR_TIMEOUT => "The passkey prompt timed out. Try again.",
			WebAuthnInterop.NTE_EXISTS => string.Concat("This authenticator or passkey provider already has a passkey for this ", profile.SubjectName, ". Use a different one."),
			WebAuthnInterop.NTE_TOKEN_KEYSET_STORAGE_FULL => "The authenticator has no free space for another passkey.",
			WebAuthnInterop.NTE_NOT_SUPPORTED or WebAuthnInterop.HRESULT_ERROR_NOT_SUPPORTED or WebAuthnInterop.NTE_INVALID_PARAMETER => string.Concat("The selected authenticator does not support the passkey features the ", profile.SubjectName, " requires (a discoverable credential with user verification). Error 0x", hResult.ToString("X8", CultureInfo.InvariantCulture), "."),
			WebAuthnInterop.NTE_NOT_FOUND or WebAuthnInterop.NTE_DEVICE_NOT_FOUND => isRegistration
				? "Windows did not create a passkey. The prompt may have been cancelled or timed out."
				: string.Concat("Windows did not return a passkey for this ", profile.SubjectName, ". The prompt may have been cancelled or timed out, or the chosen device has no passkey for this ", profile.SubjectName, "."),
			_ => string.Concat("The passkey operation failed: ", WebAuthnInterop.GetWebAuthnErrorName(hResult), " (0x", hResult.ToString("X8", CultureInfo.InvariantCulture), ").")
		};
	}

	internal static async Task<string> RemoveUnregisteredPasskeyAsync(PasskeyProfile profile, uint apiVersion, PasskeyCreationResult creation)
	{
		// Only a passkey kept by the platform authenticator, such as Windows Hello, can be deleted by the app.
		if ((creation.UsedTransport & WebAuthnInterop.WEBAUTHN_CTAP_TRANSPORT_INTERNAL) != 0U && apiVersion >= WebAuthnInterop.WEBAUTHN_API_VERSION_4)
		{
			ReadOnlyMemory<byte> credentialId = creation.CredentialId;
			if (await Task.Run(() => WebAuthnInterop.DeleteWebAuthnPlatformCredential(credentialId)))
				return " The unused passkey that was just created has been deleted from this device.";
		}

		return string.Concat(" The passkey that was just created is not used by the ", profile.SubjectName, ". You can delete it in its passkey provider, where it is listed for ", profile.RelyingPartyId, ".");
	}

	/// <summary>
	/// Windows is asked twice: first to create the passkey, then to use it once with the PRF extension.
	/// The second ceremony is exactly what unlocks the store later, so a passkey provider that can create passkeys
	/// but can't return PRF output while signing in is rejected here instead of after the user starts relying on it.
	/// Returns null on success, otherwise the reason the passkey was not added.
	/// </summary>
	/// <param name="isSetupStillCurrent">Whether the dialog that started the setup is still open and the store is still unlocked.</param>
	/// <param name="showStatus">Shows the progress of the setup in the dialog.</param>
	/// <param name="storeConfirmedPasskey">Stores the confirmed passkey. Returns null on success, otherwise the reason it was not added.</param>
	internal static async Task<string?> RegisterPasskeyAsync(
		IPasskeyStoreHost host,
		string storeId,
		uint apiVersion,
		Func<bool> isSetupStillCurrent,
		Action<string> showStatus,
		PasskeyRegistrationProgress progress,
		Func<PasskeyCreationResult, ReadOnlyMemory<byte>, string?> storeConfirmedPasskey)
	{
		PasskeyProfile profile = host.PasskeyProfile;
		List<TotpVaultPasskeyRecord> existingRecords = host.ReadPasskeyRecords(storeId);
		if (existingRecords.Count >= profile.MaxPasskeys)
			return profile.MaximumPasskeysMessage;

		// Excluding the store's own passkeys stops a second, redundant passkey on an authenticator that already has one.
		List<ReadOnlyMemory<byte>> excludeCredentialIds = GetPasskeyCredentialIds(DecodePasskeyRecords(existingRecords, profile.MaxPasskeys));

		// A random user ID per registration keeps discoverable passkeys on the same provider from replacing each other.
		byte[] userId = new byte[PasskeyUserIdSizeInBytes];
		RandomNumberGenerator.Fill(userId);
		string accountName = GetPasskeyAccountName(profile, storeId);
		byte[] creationClientData = CreatePasskeyClientDataJson(profile, "webauthn.create");
		IntPtr windowHandle = Atlas.hWnd;

		// Nothing may open a Windows Security prompt for a dialog that is already gone.
		if (!isSetupStillCurrent())
			return profile.PasskeySetupInterruptedMessage;

		showStatus("Step 1 of 2: Create the passkey in the Windows Security prompt.");
		Guid creationCancellationId = host.PasskeyCeremony.Begin();
		PasskeyCreationResult creation;
		bool creationCancelledByApp;
		try
		{
			creation = await Task.Run(() => CreatePasskeyCredential(profile, windowHandle, apiVersion, userId, accountName, creationClientData, excludeCredentialIds, creationCancellationId));
		}
		finally
		{
			creationCancelledByApp = host.PasskeyCeremony.End();
		}

		progress.Creation = creation;
		if (creationCancelledByApp || !isSetupStillCurrent())
			return profile.PasskeySetupInterruptedMessage;

		if (!creation.Succeeded)
			return GetPasskeyCeremonyFailureMessage(profile, creation.HResult, isRegistration: true);

		showStatus(string.Concat("Step 2 of 2: Use the new passkey once more so the ", profile.SubjectName, " can confirm that it supports the PRF extension."));
		byte[] prfSalt = CreatePasskeyPrfSalt(profile, storeId);
		byte[] assertionClientData = CreatePasskeyClientDataJson(profile, "webauthn.get");
		List<ReadOnlyMemory<byte>> allowCredentialIds = [creation.CredentialId];
		Guid assertionCancellationId = host.PasskeyCeremony.Begin();
		PasskeyAssertionResult assertion;
		bool assertionCancelledByApp;
		try
		{
			assertion = await Task.Run(() => GetPasskeyAssertion(profile, windowHandle, apiVersion, assertionClientData, allowCredentialIds, prfSalt, assertionCancellationId));
		}
		finally
		{
			assertionCancelledByApp = host.PasskeyCeremony.End();
		}

		try
		{
			if (assertionCancelledByApp || !isSetupStillCurrent())
				return profile.PasskeySetupInterruptedMessage;

			if (!assertion.Succeeded)
			{
				return assertion.HResult is WebAuthnInterop.NTE_USER_CANCELLED or WebAuthnInterop.HRESULT_ERROR_CANCELLED
					? "Passkey setup was cancelled before the new passkey was confirmed, so it was not added."
					: string.Concat("The passkey was created but could not be confirmed. ", GetPasskeyCeremonyFailureMessage(profile, assertion.HResult, isRegistration: false), " Some passkey providers can create passkeys but can't return the PRF secret while signing in.");
			}

			if (!assertion.RelyingPartyIdMatches || !assertion.CredentialId.Span.SequenceEqual(creation.CredentialId.Span))
				return "Windows confirmed a different passkey than the one that was just created. Try again.";

			if (!assertion.UserVerified)
				return string.Concat("The passkey provider did not verify your identity with a PIN, biometrics or device unlock, so this passkey can't protect the ", profile.SubjectName, ".");

			if (assertion.PrfOutput is not Memory<byte> prfOutput)
				return profile.PrfNotSupportedMessage;

			return storeConfirmedPasskey(creation, prfOutput);
		}
		finally
		{
			if (assertion.PrfOutput is Memory<byte> prfOutputToClear)
				CryptographicOperations.ZeroMemory(prfOutputToClear.Span);
		}
	}

	/// <summary>
	/// Wraps the store data key for the confirmed passkey and appends the entry to the store.
	/// Returns the stored passkey metadata on success, otherwise the reason the passkey was not added in <paramref name="failureMessage"/>.
	/// </summary>
	internal static PasskeyMetadata? StoreNewPasskey(IPasskeyStoreHost host, string storeId, PasskeyCreationResult creation, ReadOnlyMemory<byte> prfOutput, string requestedName, out string? failureMessage)
	{
		PasskeyProfile profile = host.PasskeyProfile;

		// Read the store again so changes made while Windows was waiting are kept, and so the entry is only added to the same store.
		List<TotpVaultPasskeyRecord> existingRecords = host.ReadPasskeyRecords(storeId);
		if (existingRecords.Count >= profile.MaxPasskeys)
		{
			failureMessage = profile.MaximumPasskeysMessage;
			return null;
		}

		if (FindDecodedPasskeyRecord(DecodePasskeyRecords(existingRecords, profile.MaxPasskeys), creation.CredentialId.Span) is not null)
		{
			failureMessage = string.Concat("This passkey is already registered for the ", profile.SubjectName, ".");
			return null;
		}

		PasskeyMetadata metadata = new(
			name: NormalizePasskeyName(requestedName, GetPasskeyTransportDescription(creation.UsedTransport)),
			createdUnixSeconds: DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
			transport: creation.UsedTransport);
		TotpVaultPasskeyRecord newRecord = host.UseDataKey(dataKey => CreatePasskeyRecord(profile, dataKey, storeId, creation.CredentialId.Span, prfOutput.Span, metadata));

		List<TotpVaultPasskeyRecord> updatedRecords = new(existingRecords.Count + 1);
		updatedRecords.AddRange(existingRecords);
		updatedRecords.Add(newRecord);
		host.WritePasskeyRecords(storeId, updatedRecords);
		failureMessage = null;
		return metadata;
	}

	/// <summary>
	/// Signs in with one of the store's passkeys and unwraps the store data key with its PRF output.
	/// It never touches the state of the section, so the caller decides how to present every outcome.
	/// </summary>
	/// <param name="readStore">Reads and validates the store's ID and passkey entries from disk.</param>
	/// <param name="isSuperseded">Whether another action took over while Windows was waiting, such as a password unlock.</param>
	/// <param name="writeInfo">Shows the instruction to use a passkey.</param>
	internal static async Task<PasskeyUnlockOutcome> AcquireDataKeyWithPasskeyAsync(
		PasskeyProfile profile,
		PasskeyCeremonyTracker ceremony,
		Func<PasskeyStoreSnapshot> readStore,
		Func<bool> isSuperseded,
		Action<string> writeInfo)
	{
		Memory<byte>? prfOutput = null;
		try
		{
			uint apiVersion = WebAuthnInterop.GetWebAuthnApiVersion();
			if (apiVersion < WebAuthnInterop.WEBAUTHN_API_VERSION_4)
				return PasskeyUnlockOutcome.Warning(profile.PasskeysNotSupportedMessage);

			PasskeyStoreSnapshot store = readStore();
			List<ReadOnlyMemory<byte>> credentialIds = GetPasskeyCredentialIds(DecodePasskeyRecords(store.PasskeyRecords, profile.MaxPasskeys));
			if (credentialIds.Count == 0)
				return PasskeyUnlockOutcome.Warning(string.Concat("This ", profile.SubjectName, " has no usable passkeys. Unlock it with its password."));

			string storeId = store.StoreId;
			byte[] prfSalt = CreatePasskeyPrfSalt(profile, storeId);
			byte[] clientDataJson = CreatePasskeyClientDataJson(profile, "webauthn.get");
			IntPtr windowHandle = Atlas.hWnd;
			writeInfo(string.Concat("Use one of this ", profile.SubjectName, "'s passkeys in the Windows Security prompt."));
			Guid cancellationId = ceremony.Begin();
			PasskeyAssertionResult assertion;
			bool cancelledByApp;
			try
			{
				assertion = await Task.Run(() => GetPasskeyAssertion(profile, windowHandle, apiVersion, clientDataJson, credentialIds, prfSalt, cancellationId));
			}
			finally
			{
				cancelledByApp = ceremony.End();
			}

			prfOutput = assertion.PrfOutput;

			// Another action took over while Windows was waiting: password unlock, import or deletion, or leaving the section.
			if (cancelledByApp || isSuperseded())
				return PasskeyUnlockOutcome.Superseded;

			if (!assertion.Succeeded)
				return PasskeyUnlockOutcome.Warning(GetPasskeyCeremonyFailureMessage(profile, assertion.HResult, isRegistration: false));

			if (!assertion.RelyingPartyIdMatches || !assertion.UserVerified)
				return PasskeyUnlockOutcome.Warning(string.Concat("The passkey provider did not confirm a user-verified sign-in for this ", profile.SubjectName, ", so the ", profile.SubjectName, " stays locked."));

			if (prfOutput is null)
				return PasskeyUnlockOutcome.Warning(string.Concat("The passkey provider did not return the PRF secret that unlocks this ", profile.SubjectName, ". Use another passkey or the ", profile.SubjectName, " password."));

			// Read the store again so an entry removed, or a store file replaced, while Windows was waiting is never used.
			PasskeyStoreSnapshot latestStore = readStore();
			DecodedPasskeyRecord? passkeyRecord = string.Equals(latestStore.StoreId, storeId, StringComparison.Ordinal)
				? FindDecodedPasskeyRecord(DecodePasskeyRecords(latestStore.PasskeyRecords, profile.MaxPasskeys), assertion.CredentialId.Span)
				: null;
			if (passkeyRecord is null)
				return PasskeyUnlockOutcome.Warning(string.Concat("The selected passkey is not registered for this ", profile.SubjectName, " anymore. Use another passkey or the ", profile.SubjectName, " password."));

			byte[] dataKey = UnwrapDataKeyWithPasskey(profile, passkeyRecord, storeId, prfOutput.Value.Span);
			return PasskeyUnlockOutcome.Unlocked(dataKey, storeId, passkeyRecord);
		}
		finally
		{
			if (prfOutput is Memory<byte> prfOutputToClear)
				CryptographicOperations.ZeroMemory(prfOutputToClear.Span);
		}
	}
}

/// <summary>
/// The ID and the passkey entries of a store as read from disk.
/// </summary>
internal sealed class PasskeyStoreSnapshot(string storeId, List<TotpVaultPasskeyRecord> passkeyRecords)
{
	internal string StoreId => storeId;
	internal List<TotpVaultPasskeyRecord> PasskeyRecords => passkeyRecords;
}

/// <summary>
/// The result of <see cref="SecureVaultPasskeys.AcquireDataKeyWithPasskeyAsync"/>.
/// Exactly one of these is true: <see cref="GetDataKey"/> returns a key, <see cref="WarningMessage"/> is set, or <see cref="IsSuperseded"/> is true.
/// </summary>
internal sealed class PasskeyUnlockOutcome
{
	private PasskeyUnlockOutcome(byte[]? dataKey, string? storeId, DecodedPasskeyRecord? passkeyRecord, string? warningMessage, bool isSuperseded)
	{
		this.dataKey = dataKey;
		StoreId = storeId;
		PasskeyRecord = passkeyRecord;
		WarningMessage = warningMessage;
		IsSuperseded = isSuperseded;
	}

	private readonly byte[]? dataKey;

	// Pinned data key. The receiver owns it and must clear it.
	internal byte[]? GetDataKey() => dataKey;
	internal string? StoreId { get; }
	internal DecodedPasskeyRecord? PasskeyRecord { get; }
	internal string? WarningMessage { get; }
	internal bool IsSuperseded { get; }

	internal static readonly PasskeyUnlockOutcome Superseded = new(null, null, null, null, true);
	internal static PasskeyUnlockOutcome Warning(string message) => new(null, null, null, message, false);
	internal static PasskeyUnlockOutcome Unlocked(byte[] dataKey, string storeId, DecodedPasskeyRecord passkeyRecord) => new(dataKey, storeId, passkeyRecord, null, false);
}

internal sealed class PasskeyDisplayEntry(string? storageKey, string name, string details, bool isReadable)
{
	// The raw CredentialId value of the store entry, used to find the entry again even when it is damaged.
	internal string? StorageKey => storageKey;
	internal string Name => name;
	internal string Details => details;
	internal bool IsReadable => isReadable;
}

internal sealed class PasskeyMetadata(string name, long createdUnixSeconds, uint transport)
{
	internal string Name => name;
	internal long CreatedUnixSeconds => createdUnixSeconds;
	internal uint Transport => transport;
}

// The decoded values are only read, so they are exposed as read-only memory over the decoded arrays without copying them.
internal sealed class DecodedPasskeyRecord(ReadOnlyMemory<byte> credentialId, ReadOnlyMemory<byte> wrapNonce, ReadOnlyMemory<byte> wrapTag, ReadOnlyMemory<byte> wrappedVaultKey, ReadOnlyMemory<byte> metadataNonce, ReadOnlyMemory<byte> metadataTag, ReadOnlyMemory<byte> metadataCiphertext)
{
	internal ReadOnlyMemory<byte> CredentialId => credentialId;
	internal ReadOnlyMemory<byte> WrapNonce => wrapNonce;
	internal ReadOnlyMemory<byte> WrapTag => wrapTag;
	internal ReadOnlyMemory<byte> WrappedVaultKey => wrappedVaultKey;
	internal ReadOnlyMemory<byte> MetadataNonce => metadataNonce;
	internal ReadOnlyMemory<byte> MetadataTag => metadataTag;
	internal ReadOnlyMemory<byte> MetadataCiphertext => metadataCiphertext;
}

internal sealed class PasskeyCreationResult(int hResult, ReadOnlyMemory<byte> credentialId, uint usedTransport)
{
	internal int HResult => hResult;
	internal ReadOnlyMemory<byte> CredentialId => credentialId;
	internal uint UsedTransport => usedTransport;
	internal bool Succeeded => hResult >= 0 && credentialId.Length > 0;
}

internal sealed class PasskeyAssertionResult(int hResult, ReadOnlyMemory<byte> credentialId, byte[]? prfOutput, bool userVerified, bool relyingPartyIdMatches)
{
	internal int HResult => hResult;
	internal ReadOnlyMemory<byte> CredentialId => credentialId;

	// Writable memory over the pinned PRF output array so the caller can still zero it in place.
	internal Memory<byte>? PrfOutput => prfOutput?.AsMemory();
	internal bool UserVerified => userVerified;
	internal bool RelyingPartyIdMatches => relyingPartyIdMatches;
	internal bool Succeeded => hResult >= 0 && credentialId.Length > 0;
}

internal sealed class PasskeyRegistrationProgress
{
	internal PasskeyCreationResult? Creation { get; set; }
}

/// <summary>
/// The passkey management dialog of an unlocked store. Each section owns one instance for its store host.
/// </summary>
internal sealed class PasskeyManagementDialog(IPasskeyStoreHost host, Style? holdTitleStyle)
{
	private const double PasskeyDialogWidth = 500D;

	private PasskeyDialogControls? activePasskeyDialogControls;
	private Action? hideActivePasskeyDialog;

	// The store whose passkeys the open dialog manages.
	private string? activeStoreId;

	/// <summary>
	/// Closes the dialog when it is open, for example because the store was locked.
	/// </summary>
	internal void Hide() => hideActivePasskeyDialog?.Invoke();

	/// <summary>
	/// Opens the passkey management dialog of the unlocked store.
	/// </summary>
	internal async Task ShowAsync(string storeId, InfoBarSettings errorInfoBar)
	{
		if (activePasskeyDialogControls is not null)
			return;

		try
		{
			PasskeyDialogControls dialogControls = CreatePasskeyDialogControls(storeId);
			using ContentDialogV2 passkeyDialog = new()
			{
				Title = host.PasskeyProfile.DialogTitle,
				Content = dialogControls.Root,
				CloseButtonText = "Close",
				DefaultButton = ContentDialogButton.None
			};
			activePasskeyDialogControls = dialogControls;
			activeStoreId = storeId;
			hideActivePasskeyDialog = passkeyDialog.Hide;
			RefreshPasskeyManagementDialog();
			_ = await passkeyDialog.ShowAsync();
		}
		catch (Exception ex)
		{
			errorInfoBar.WriteError(ex);
		}
		finally
		{
			activePasskeyDialogControls = null;
			activeStoreId = null;
			hideActivePasskeyDialog = null;

			// Closing the dialog abandons a passkey setup whose Windows Security prompt is still open.
			host.PasskeyCeremony.Cancel();
		}
	}

	private PasskeyDialogControls CreatePasskeyDialogControls(string storeId)
	{
		PasskeyProfile profile = host.PasskeyProfile;
		string subject = profile.SubjectName;
		StackPanel root = new()
		{
			Width = PasskeyDialogWidth,
			Spacing = 12D
		};
		root.Children.Add(new TextBlock
		{
			Text = string.Concat("Passkeys can unlock this ", subject, " instead of its password, for example Windows Hello or a security key. Each passkey stores its own encrypted copy of the ", subject, " key, so the ", subject, " password keeps working and the ", subject, " encryption does not change."),
			TextWrapping = TextWrapping.WrapWholeWords
		});
		root.Children.Add(new TextBlock
		{
			Text = string.Concat("Adding a passkey requires the current ", subject, " password. If you unlocked with a passkey and don't remember the password, set a new one with Change ", subject, " password first. The passkey provider must support the WebAuthn PRF extension. Windows asks twice when you add a passkey: once to create it and once to confirm that it can unlock the ", subject, ". Passkeys are saved in your provider for ", profile.RelyingPartyId, " with the account name \"", SecureVaultPasskeys.GetPasskeyAccountName(profile, storeId), "\"."),
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, "CaptionTextBlockStyle")
		});

		InfoBar statusInfoBar = new()
		{
			IsOpen = false,
			IsClosable = true
		};
		root.Children.Add(statusInfoBar);

		TextBlock summaryTextBlock = new()
		{
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, "BodyStrongTextBlockStyle")
		};
		root.Children.Add(summaryTextBlock);

		StackPanel listPanel = new()
		{
			Spacing = 8D
		};
		root.Children.Add(listPanel);

		PasswordBox passwordBox = new()
		{
			Header = string.Concat("Current ", subject, " password"),
			PlaceholderText = "Required to add a passkey",
			PasswordRevealMode = PasswordRevealMode.Peek
		};
		root.Children.Add(passwordBox);

		TextBox nameTextBox = new()
		{
			Header = "Name for a new passkey",
			PlaceholderText = "For example: Windows Hello or YubiKey",
			MaxLength = SecureVaultPasskeys.MaxPasskeyNameLength
		};
		Button addButton = new()
		{
			Content = SecureVaultDialogs.CreateIconTextContent("\uE710", "Add passkey"),
			VerticalAlignment = VerticalAlignment.Bottom
		};
		ProgressRing progressRing = new()
		{
			Width = 24D,
			Height = 24D,
			IsIndeterminate = true,
			IsActive = false,
			Visibility = Visibility.Collapsed,
			VerticalAlignment = VerticalAlignment.Bottom,
			Margin = new Thickness(0D, 0D, 0D, 4D)
		};
		Grid addGrid = new()
		{
			ColumnSpacing = 8D
		};
		addGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1D, GridUnitType.Star) });
		addGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
		addGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
		Grid.SetColumn(nameTextBox, 0);
		Grid.SetColumn(addButton, 1);
		Grid.SetColumn(progressRing, 2);
		addGrid.Children.Add(nameTextBox);
		addGrid.Children.Add(addButton);
		addGrid.Children.Add(progressRing);
		root.Children.Add(addGrid);

		addButton.Click += (sender, args) => AddPasskey();
		nameTextBox.KeyDown += (sender, args) => _ = SecureVaultDialogs.TryHandleEnterKey(args, AddPasskey);
		passwordBox.KeyDown += (sender, args) => _ = SecureVaultDialogs.TryHandleEnterKey(args, AddPasskey);

		return new(root, statusInfoBar, summaryTextBlock, listPanel, passwordBox, nameTextBox, addButton, progressRing);
	}

	/// <summary>
	/// Rebuilds the passkey list of the open management dialog from the store on disk.
	/// </summary>
	private void RefreshPasskeyManagementDialog()
	{
		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		if (dialogControls is null)
			return;

		PasskeyProfile profile = host.PasskeyProfile;
		dialogControls.ListPanel.Children.Clear();
		dialogControls.RowActionButtons.Clear();
		dialogControls.IsPasskeyListAvailable = false;
		int registeredCount = 0;
		string? storeId = activeStoreId;
		if (storeId is not null && host.IsStoreStillUnlocked(storeId))
		{
			try
			{
				List<PasskeyDisplayEntry> entries = ReadPasskeyDisplayEntries(storeId);
				registeredCount = entries.Count;
				foreach (PasskeyDisplayEntry entry in CollectionsMarshal.AsSpan(entries))
					dialogControls.ListPanel.Children.Add(CreatePasskeyListRow(entry, dialogControls));
				dialogControls.IsPasskeyListAvailable = true;
			}
			catch (Exception ex)
			{
				ShowPasskeyDialogStatus(InfoBarSeverity.Error, ex.Message);
			}
		}

		if (registeredCount == 0)
		{
			dialogControls.ListPanel.Children.Add(new TextBlock
			{
				Text = string.Concat("No passkeys are registered for this ", profile.SubjectName, " yet."),
				TextWrapping = TextWrapping.WrapWholeWords
			});
		}

		dialogControls.RegisteredPasskeyCount = registeredCount;
		dialogControls.SummaryTextBlock.Text = string.Concat(
			"Registered passkeys: ",
			registeredCount.ToString(CultureInfo.InvariantCulture),
			" of ",
			profile.MaxPasskeys.ToString(CultureInfo.InvariantCulture),
			registeredCount >= profile.MaxPasskeys ? ". Remove one to add another." : string.Empty);
		UpdateInteractivity();
	}

	/// <summary>
	/// Enables or disables the dialog controls based on the state of the store and of the running passkey operation.
	/// </summary>
	internal void UpdateInteractivity()
	{
		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		if (dialogControls is null)
			return;

		string? storeId = activeStoreId;
		bool isOperationInProgress = host.IsPasskeyOperationInProgress;
		bool canModifyPasskeys = storeId is not null && host.IsStoreStillUnlocked(storeId) && !isOperationInProgress && dialogControls.IsPasskeyListAvailable;
		bool canAddPasskey = canModifyPasskeys && dialogControls.RegisteredPasskeyCount < host.PasskeyProfile.MaxPasskeys;
		dialogControls.AddButton.IsEnabled = canAddPasskey;
		dialogControls.PasswordBox.IsEnabled = canAddPasskey;
		dialogControls.NameTextBox.IsEnabled = canAddPasskey;
		dialogControls.ProgressRing.IsActive = isOperationInProgress;
		dialogControls.ProgressRing.Visibility = isOperationInProgress ? Visibility.Visible : Visibility.Collapsed;
		foreach (Button actionButton in CollectionsMarshal.AsSpan(dialogControls.RowActionButtons))
			actionButton.IsEnabled = canModifyPasskeys;
	}

	private Border CreatePasskeyListRow(PasskeyDisplayEntry entry, PasskeyDialogControls dialogControls)
	{
		Grid rowGrid = new()
		{
			ColumnSpacing = 12D
		};
		rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
		rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1D, GridUnitType.Star) });
		rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

		FontIcon entryIcon = new()
		{
			Glyph = entry.IsReadable ? "\uE928" : "\uE7BA",
			FontSize = 20D,
			VerticalAlignment = VerticalAlignment.Center
		};
		Grid.SetColumn(entryIcon, 0);
		rowGrid.Children.Add(entryIcon);

		StackPanel textPanel = new()
		{
			Spacing = 2D,
			VerticalAlignment = VerticalAlignment.Center
		};
		textPanel.Children.Add(new TextBlock
		{
			Text = entry.Name,
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, "BodyStrongTextBlockStyle")
		});
		textPanel.Children.Add(new TextBlock
		{
			Text = entry.Details,
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, "CaptionTextBlockStyle")
		});
		Grid.SetColumn(textPanel, 1);
		rowGrid.Children.Add(textPanel);

		StackPanel actionsPanel = new()
		{
			Orientation = Orientation.Horizontal,
			Spacing = 8D,
			VerticalAlignment = VerticalAlignment.Center
		};
		if (entry.IsReadable)
		{
			Button renameButton = CreatePasskeyRenameButton(entry);
			actionsPanel.Children.Add(renameButton);
			dialogControls.RowActionButtons.Add(renameButton);
		}

		Button removeButton = CreatePasskeyRemoveButton(entry);
		actionsPanel.Children.Add(removeButton);
		dialogControls.RowActionButtons.Add(removeButton);
		Grid.SetColumn(actionsPanel, 2);
		rowGrid.Children.Add(actionsPanel);

		return new()
		{
			Padding = new Thickness(12D),
			CornerRadius = new CornerRadius(8D),
			BorderThickness = new Thickness(1D),
			BorderBrush = new SolidColorBrush(Color.FromArgb(60, 128, 128, 128)),
			Background = new SolidColorBrush(Color.FromArgb(24, 128, 128, 128)),
			Child = rowGrid
		};
	}

	private Button CreatePasskeyRenameButton(PasskeyDisplayEntry entry)
	{
		Button renameButton = new()
		{
			Content = new FontIcon
			{
				Glyph = "\uE8AC",
				FontSize = 14D
			}
		};
		ToolTipService.SetToolTip(renameButton, "Rename passkey");
		Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(renameButton, string.Concat("Rename passkey ", entry.Name));

		TextBox renameTextBox = new()
		{
			Header = "Passkey name",
			MaxLength = SecureVaultPasskeys.MaxPasskeyNameLength,
			Width = 260D
		};
		Button saveButton = new()
		{
			Content = "Save",
			HorizontalAlignment = HorizontalAlignment.Right
		};
		StackPanel flyoutPanel = new()
		{
			Spacing = 8D
		};
		flyoutPanel.Children.Add(renameTextBox);
		flyoutPanel.Children.Add(saveButton);
		Flyout renameFlyout = new()
		{
			Content = flyoutPanel
		};

		void CommitRename()
		{
			if (!RenamePasskey(entry.StorageKey, renameTextBox.Text))
				return;

			renameFlyout.Hide();
			RefreshPasskeyManagementDialog();
		}

		saveButton.Click += (sender, args) => CommitRename();
		renameTextBox.KeyDown += (sender, args) => _ = SecureVaultDialogs.TryHandleEnterKey(args, CommitRename);
		renameFlyout.Opened += (sender, args) =>
		{
			renameTextBox.Text = entry.Name;
			renameTextBox.SelectAll();
			_ = renameTextBox.Focus(FocusState.Programmatic);
		};
		renameButton.Flyout = renameFlyout;
		return renameButton;
	}

	private Button CreatePasskeyRemoveButton(PasskeyDisplayEntry entry)
	{
		string subject = host.PasskeyProfile.SubjectName;
		Button removeButton = new()
		{
			Content = new FontIcon
			{
				Glyph = "\uE74D",
				FontSize = 14D
			}
		};
		ToolTipService.SetToolTip(removeButton, string.Concat("Remove passkey from the ", subject));
		Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(removeButton, string.Concat("Remove passkey ", entry.Name));

		// The hold surface is created on every opening so an interrupted hold never leaves stale progress behind.
		Flyout removeFlyout = new();
		removeFlyout.Opening += (sender, args) => removeFlyout.Content = SecureVaultDialogs.CreateDestructiveHoldConfirmationContent(
			titleText: "Remove passkey",
			warningTextValue: string.Concat("This removes \"", entry.Name, "\" from the ", subject, " file, so it can no longer unlock it. The ", subject, " password and the other passkeys keep working. Like an old password, the passkey still opens copies of the ", subject, " file made before now, such as backups. Keep holding the circular button for three seconds to confirm."),
			holdDurationMilliseconds: SecureVaultDialogs.ShortVaultHoldDurationMilliseconds,
			confirmedAction: () =>
			{
				removeFlyout.Hide();
				RemovePasskey(entry.StorageKey, entry.Name);
				RefreshPasskeyManagementDialog();
			},
			titleStyle: holdTitleStyle);
		removeButton.Flyout = removeFlyout;
		return removeButton;
	}

	private void ShowPasskeyDialogStatus(InfoBarSeverity severity, string message)
	{
		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		if (dialogControls is not null)
		{
			dialogControls.StatusInfoBar.Severity = severity;
			dialogControls.StatusInfoBar.Message = message;
			dialogControls.StatusInfoBar.IsOpen = true;
			return;
		}

		// The dialog was closed, so keep the result visible on whichever surface the user currently sees.
		host.ReportPasskeyStatusFallback(severity, message);
	}

	private void ReportPasskeySuccess(string message)
	{
		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		if (dialogControls is not null)
		{
			dialogControls.StatusInfoBar.Severity = InfoBarSeverity.Success;
			dialogControls.StatusInfoBar.Message = message;
			dialogControls.StatusInfoBar.IsOpen = true;
		}

		host.ReportPasskeySuccess(message);
	}

	/// <summary>
	/// Reads every passkey entry of the unlocked store and decrypts its name for display.
	/// Damaged entries are still listed so they can be removed.
	/// </summary>
	private List<PasskeyDisplayEntry> ReadPasskeyDisplayEntries(string storeId)
	{
		PasskeyProfile profile = host.PasskeyProfile;
		List<TotpVaultPasskeyRecord> records = host.ReadPasskeyRecords(storeId);
		List<PasskeyDisplayEntry> entries = new(records.Count);
		if (records.Count == 0)
			return entries;

		byte[] metadataKey = SecureVaultPasskeys.DeriveCurrentPasskeyMetadataKey(host, storeId);
		try
		{
			foreach (TotpVaultPasskeyRecord? record in CollectionsMarshal.AsSpan(records))
			{
				DecodedPasskeyRecord? decodedRecord = SecureVaultPasskeys.DecodePasskeyRecord(record);
				PasskeyMetadata? metadata = decodedRecord is null ? null : SecureVaultPasskeys.DecryptPasskeyMetadata(profile, decodedRecord, metadataKey, storeId);
				entries.Add(metadata is null
					? new(record?.CredentialId, "Unreadable passkey entry", string.Concat("This entry is damaged or was changed outside the app, so it can't unlock the ", profile.SubjectName, ". Remove it, then add the passkey again."), isReadable: false)
					: new(record?.CredentialId, metadata.Name, SecureVaultPasskeys.FormatPasskeyDetails(metadata), isReadable: true));
			}
		}
		finally
		{
			CryptographicOperations.ZeroMemory(metadataKey);
		}

		return entries;
	}

	/// <summary>
	/// A passkey setup belongs to the dialog that started it. It stops when that dialog closes, which also happens when the store locks,
	/// even if the store is unlocked again or the dialog is reopened while Windows or the password check is still busy.
	/// </summary>
	private bool IsPasskeySetupStillCurrent(string storeId, PasskeyDialogControls dialogControls) => ReferenceEquals(activePasskeyDialogControls, dialogControls) && host.IsStoreStillUnlocked(storeId);

	/// <summary>
	/// Registers a new passkey for the unlocked store after confirming the store password.
	/// </summary>
	private async void AddPasskey()
	{
		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		if (dialogControls is null || host.IsPasskeyOperationInProgress)
			return;

		PasskeyProfile profile = host.PasskeyProfile;
		string? activeId = activeStoreId;
		if (activeId is null || !host.IsStoreStillUnlocked(activeId))
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("Unlock the ", profile.SubjectName, " before adding a passkey."));
			return;
		}

		if (dialogControls.PasswordBox.Password.Length == 0)
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("Enter the current ", profile.SubjectName, " password to add a passkey."));
			_ = dialogControls.PasswordBox.Focus(FocusState.Programmatic);
			return;
		}

		uint apiVersion = WebAuthnInterop.GetWebAuthnApiVersion();
		if (apiVersion < WebAuthnInterop.WEBAUTHN_API_VERSION_4)
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Warning, profile.PasskeysNotSupportedMessage);
			return;
		}

		string storeId = activeId;
		string requestedName = dialogControls.NameTextBox.Text;
		byte[] passwordBytes = SecureVaultCryptography.EncodePasswordToPinnedUtf8(dialogControls.PasswordBox.Password.AsSpan());
		dialogControls.PasswordBox.Password = string.Empty;
		PasskeyRegistrationProgress progress = new();
		host.IsPasskeyOperationInProgress = true;
		try
		{
			string? failureMessage;
			try
			{
				// A passkey outlives later password changes, so adding one needs the password and not just an unlocked, possibly unattended, store.
				failureMessage = await ConfirmPasswordAsync(storeId, passwordBytes, dialogControls);
				failureMessage ??= await SecureVaultPasskeys.RegisterPasskeyAsync(
					host,
					storeId,
					apiVersion,
					() => IsPasskeySetupStillCurrent(storeId, dialogControls),
					message => ShowPasskeyDialogStatus(InfoBarSeverity.Informational, message),
					progress,
					(creation, prfOutput) => StoreConfirmedPasskey(storeId, creation, prfOutput, requestedName));
			}
			catch (Exception ex)
			{
				failureMessage = ex.Message;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(passwordBytes);
			}

			if (failureMessage is not null)
			{
				// A passkey that Windows already created but the store doesn't use would only confuse the user later.
				if (progress.Creation is { Succeeded: true } creation)
					failureMessage = string.Concat(failureMessage, await SecureVaultPasskeys.RemoveUnregisteredPasskeyAsync(profile, apiVersion, creation));

				ShowPasskeyDialogStatus(InfoBarSeverity.Warning, failureMessage);
			}
		}
		catch (Exception ex)
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Error, ex.Message);
		}
		finally
		{
			host.IsPasskeyOperationInProgress = false;
			RefreshPasskeyManagementDialog();
		}
	}

	private string? StoreConfirmedPasskey(string storeId, PasskeyCreationResult creation, ReadOnlyMemory<byte> prfOutput, string requestedName)
	{
		PasskeyMetadata? metadata = SecureVaultPasskeys.StoreNewPasskey(host, storeId, creation, prfOutput, requestedName, out string? failureMessage);
		if (metadata is null)
			return failureMessage;

		PasskeyDialogControls? dialogControls = activePasskeyDialogControls;
		dialogControls?.NameTextBox.Text = string.Empty;

		ReportPasskeySuccess(string.Concat("Added passkey \"", metadata.Name, "\". It can now unlock the ", host.PasskeyProfile.SubjectName, "."));
		return null;
	}

	/// <summary>
	/// Checks that the entered password opens this store and yields the loaded data key.
	/// Returns null when it does, otherwise the reason it does not. Clears the password bytes before returning.
	/// </summary>
	private async Task<string?> ConfirmPasswordAsync(string storeId, byte[] passwordBytes, PasskeyDialogControls dialogControls)
	{
		PasskeyProfile profile = host.PasskeyProfile;
		byte[]? passwordDataKey = null;
		try
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Informational, string.Concat("Checking the ", profile.SubjectName, " password..."));

			// The password key derivation takes about a second, so it runs off the UI thread.
			passwordDataKey = await Task.Run(() => host.TryUnwrapDataKeyWithPassword(storeId, passwordBytes));
			if (!IsPasskeySetupStillCurrent(storeId, dialogControls))
				return profile.PasskeySetupInterruptedMessage;

			if (passwordDataKey is null)
				return profile.IncorrectPasswordForPasskeyMessage;

			byte[] confirmedDataKey = passwordDataKey;
			return host.UseDataKey(dataKey => CryptographicOperations.FixedTimeEquals(confirmedDataKey, dataKey)) ? null : profile.IncorrectPasswordForPasskeyMessage;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordBytes);
			if (passwordDataKey is not null)
				CryptographicOperations.ZeroMemory(passwordDataKey);
		}
	}

	private bool RenamePasskey(string? storageKey, string requestedName)
	{
		if (host.IsPasskeyOperationInProgress)
			return false;

		PasskeyProfile profile = host.PasskeyProfile;
		string? activeId = activeStoreId;
		if (activeId is null || !host.IsStoreStillUnlocked(activeId))
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("Unlock the ", profile.SubjectName, " before renaming a passkey."));
			return false;
		}

		string storeId = activeId;
		try
		{
			List<TotpVaultPasskeyRecord> records = host.ReadPasskeyRecords(storeId);
			int recordIndex = SecureVaultPasskeys.FindPasskeyRecordIndex(records, storageKey);
			DecodedPasskeyRecord? decodedRecord = recordIndex < 0 ? null : SecureVaultPasskeys.DecodePasskeyRecord(records[recordIndex]);
			if (decodedRecord is null)
			{
				ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("That passkey is no longer registered for this ", profile.SubjectName, ", or its entry is damaged."));
				return false;
			}

			byte[] metadataKey = SecureVaultPasskeys.DeriveCurrentPasskeyMetadataKey(host, storeId);
			try
			{
				PasskeyMetadata? metadata = SecureVaultPasskeys.DecryptPasskeyMetadata(profile, decodedRecord, metadataKey, storeId);
				if (metadata is null)
				{
					ShowPasskeyDialogStatus(InfoBarSeverity.Warning, "This passkey entry is damaged and can't be renamed. Remove it, then add the passkey again.");
					return false;
				}

				string newName = SecureVaultPasskeys.NormalizePasskeyName(requestedName, metadata.Name);
				if (string.Equals(newName, metadata.Name, StringComparison.Ordinal))
					return true;

				TotpVaultEncryptedRecord encryptedMetadata = SecureVaultPasskeys.EncryptPasskeyMetadata(profile, metadataKey, storeId, decodedRecord.CredentialId.Span, new(newName, metadata.CreatedUnixSeconds, metadata.Transport));
				List<TotpVaultPasskeyRecord> updatedRecords = new(records);
				updatedRecords[recordIndex] = records[recordIndex].WithMetadata(encryptedMetadata.Nonce, encryptedMetadata.Tag, encryptedMetadata.Ciphertext);
				host.WritePasskeyRecords(storeId, updatedRecords);
				ReportPasskeySuccess(string.Concat("Renamed passkey \"", metadata.Name, "\" to \"", newName, "\"."));
				return true;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(metadataKey);
			}
		}
		catch (Exception ex)
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Error, ex.Message);
			return false;
		}
	}

	private void RemovePasskey(string? storageKey, string displayName)
	{
		if (host.IsPasskeyOperationInProgress)
			return;

		PasskeyProfile profile = host.PasskeyProfile;
		string? activeId = activeStoreId;
		if (activeId is null || !host.IsStoreStillUnlocked(activeId))
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("Unlock the ", profile.SubjectName, " before removing a passkey."));
			return;
		}

		try
		{
			List<TotpVaultPasskeyRecord> records = host.ReadPasskeyRecords(activeId);
			int recordIndex = SecureVaultPasskeys.FindPasskeyRecordIndex(records, storageKey);
			if (recordIndex < 0)
			{
				ShowPasskeyDialogStatus(InfoBarSeverity.Warning, string.Concat("That passkey is no longer registered for this ", profile.SubjectName, "."));
				return;
			}

			List<TotpVaultPasskeyRecord> remainingRecords = new(records);
			remainingRecords.RemoveAt(recordIndex);
			host.WritePasskeyRecords(activeId, remainingRecords);
			ReportPasskeySuccess(string.Concat("Removed passkey \"", displayName, "\" from the ", profile.SubjectName, ". The passkey itself still exists in its passkey provider, where you can delete it."));
		}
		catch (Exception ex)
		{
			ShowPasskeyDialogStatus(InfoBarSeverity.Error, ex.Message);
		}
	}

	private sealed class PasskeyDialogControls(StackPanel root, InfoBar statusInfoBar, TextBlock summaryTextBlock, StackPanel listPanel, PasswordBox passwordBox, TextBox nameTextBox, Button addButton, ProgressRing progressRing)
	{
		internal StackPanel Root => root;
		internal InfoBar StatusInfoBar => statusInfoBar;
		internal TextBlock SummaryTextBlock => summaryTextBlock;
		internal StackPanel ListPanel => listPanel;
		internal PasswordBox PasswordBox => passwordBox;
		internal TextBox NameTextBox => nameTextBox;
		internal Button AddButton => addButton;
		internal ProgressRing ProgressRing => progressRing;
		internal List<Button> RowActionButtons { get; } = [];
		internal int RegisteredPasskeyCount { get; set; }
		internal bool IsPasskeyListAvailable { get; set; }
	}
}

/// <summary>
/// Windows WebAuthn API interop shared by every passkey implementation of the app.
/// </summary>
internal static class WebAuthnInterop
{
	// https://github.com/microsoft/webauthn/blob/master/webauthn.h
	internal const uint WEBAUTHN_API_VERSION_3 = 3;
	internal const uint WEBAUTHN_API_VERSION_4 = 4;
	internal const uint WEBAUTHN_API_VERSION_6 = 6;
	internal const uint WEBAUTHN_API_VERSION_7 = 7;
	internal const uint WEBAUTHN_API_VERSION_8 = 8;
	internal const uint WEBAUTHN_API_VERSION_9 = 9;
	internal const uint WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION = 1;
	internal const uint WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION = 1;
	internal const uint WEBAUTHN_CLIENT_DATA_CURRENT_VERSION = 1;
	internal const uint WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION = 1;
	internal const uint WEBAUTHN_CREDENTIAL_CURRENT_VERSION = 1;
	internal const uint WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3 = 3;
	internal const uint WEBAUTHN_ASSERTION_VERSION_3 = 3;
	internal const int WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256 = -7;
	internal const int WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256 = -257;
	// https://learn.microsoft.com/windows/win32/webauthn/webauthn-constants
	internal const uint WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY = 0;
	internal const uint WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED = 1;
	internal const uint WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE = 1;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_USB = 0x00000001;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_NFC = 0x00000002;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_BLE = 0x00000004;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_INTERNAL = 0x00000010;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_HYBRID = 0x00000020;
	internal const uint WEBAUTHN_CTAP_TRANSPORT_SMART_CARD = 0x00000040;
	internal const int WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH = 32;
	internal const string WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY = "public-key";
	internal const string WEBAUTHN_HASH_ALGORITHM_SHA_256 = "SHA-256";
	internal const string WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET = "hmac-secret";

	// HRESULTs returned by the WebAuthn APIs, as documented for WebAuthNGetErrorName.
	internal const int NTE_EXISTS = unchecked((int)0x8009000F);
	internal const int NTE_NOT_FOUND = unchecked((int)0x80090011);
	internal const int NTE_TOKEN_KEYSET_STORAGE_FULL = unchecked((int)0x80090023);
	internal const int NTE_INVALID_PARAMETER = unchecked((int)0x80090027);
	internal const int NTE_NOT_SUPPORTED = unchecked((int)0x80090029);
	internal const int NTE_DEVICE_NOT_FOUND = unchecked((int)0x80090035);
	internal const int NTE_USER_CANCELLED = unchecked((int)0x80090036);
	internal const int HRESULT_ERROR_NOT_SUPPORTED = unchecked((int)0x80070032);
	internal const int HRESULT_ERROR_CANCELLED = unchecked((int)0x800704C7);
	internal const int HRESULT_ERROR_TIMEOUT = unchecked((int)0x800705B4);

	// Limits used to validate what Windows returns before it is read.
	internal const int MaxWebAuthnCredentialIdSizeInBytes = 1023;
	internal const int MaxWebAuthnBufferSizeInBytes = 65536;
	internal const int WebAuthnAuthenticatorDataMinimumSizeInBytes = 37;
	internal const byte WebAuthnAuthenticatorDataUserVerifiedFlag = 0x04;

	/// <summary>
	/// Returns the WebAuthn API version of this Windows installation, or 0 when the WebAuthn API is not available.
	/// </summary>
	internal static uint GetWebAuthnApiVersion()
	{
		try
		{
			return NativeMethods.WebAuthNGetApiVersionNumber();
		}
		catch (DllNotFoundException)
		{
			return 0U;
		}
		catch (EntryPointNotFoundException)
		{
			return 0U;
		}
	}

	/// <summary>
	/// Creates an ID that <see cref="CancelWebAuthnOperation"/> can use to close a pending Windows Security prompt.
	/// Returns <see cref="Guid.Empty"/> when Windows can't provide one.
	/// </summary>
	internal static Guid CreateWebAuthnCancellationId()
	{
		try
		{
			unsafe
			{
				Guid cancellationId;
				return NativeMethods.WebAuthNGetCancellationId(&cancellationId) < 0 ? Guid.Empty : cancellationId;
			}
		}
		catch (DllNotFoundException)
		{
			return Guid.Empty;
		}
		catch (EntryPointNotFoundException)
		{
			return Guid.Empty;
		}
	}

	/// <summary>
	/// Closes the pending Windows Security prompt that was started with this cancellation ID.
	/// </summary>
	internal static bool CancelWebAuthnOperation(Guid cancellationId)
	{
		if (cancellationId == Guid.Empty)
			return false;

		try
		{
			unsafe
			{
				return NativeMethods.WebAuthNCancelCurrentOperation(&cancellationId) >= 0;
			}
		}
		catch (DllNotFoundException)
		{
			return false;
		}
		catch (EntryPointNotFoundException)
		{
			return false;
		}
	}

	/// <summary>
	/// Deletes a passkey kept by the platform authenticator. Returns false when it could not be deleted.
	/// </summary>
	internal static bool DeleteWebAuthnPlatformCredential(ReadOnlyMemory<byte> credentialId)
	{
		if (credentialId.Length == 0)
			return false;

		try
		{
			unsafe
			{
				fixed (byte* credentialIdPointer = credentialId.Span)
				{
					return NativeMethods.WebAuthNDeletePlatformCredential((uint)credentialId.Length, credentialIdPointer) >= 0;
				}
			}
		}
		catch (DllNotFoundException)
		{
			return false;
		}
		catch (EntryPointNotFoundException)
		{
			return false;
		}
	}

	/// <summary>
	/// Returns the W3C error name of a WebAuthn HRESULT, such as NotAllowedError.
	/// </summary>
	internal static string GetWebAuthnErrorName(int hResult)
	{
		try
		{
			unsafe
			{
				char* errorName = NativeMethods.WebAuthNGetErrorName(hResult);
				return errorName is null ? "UnknownError" : new string(errorName);
			}
		}
		catch (DllNotFoundException)
		{
			return "UnknownError";
		}
		catch (EntryPointNotFoundException)
		{
			return "UnknownError";
		}
	}

	/// <summary>
	/// Creates a discoverable passkey with user verification required and asks the authenticator to enable the PRF (hmac-secret) extension.
	/// Blocks until the Windows Security prompt is finished, so it must not be called on the UI thread.
	/// Returns the HRESULT; the outputs are only filled when it succeeds.
	/// </summary>
	internal static int MakeWebAuthnCredential(
		IntPtr windowHandle,
		uint apiVersion,
		string relyingPartyId,
		string relyingPartyName,
		byte[] userId,
		string userName,
		byte[] clientDataJson,
		List<ReadOnlyMemory<byte>> excludeCredentialIds,
		uint timeoutMilliseconds,
		Guid cancellationId,
		out byte[] credentialId,
		out uint usedTransport)
	{
		credentialId = [];
		usedTransport = 0U;
		byte[] excludeCredentialIdBuffer = JoinWebAuthnCredentialIds(excludeCredentialIds);
		WEBAUTHN_CREDENTIAL[] excludeCredentials = new WEBAUTHN_CREDENTIAL[excludeCredentialIds.Count];
		WEBAUTHN_COSE_CREDENTIAL_PARAMETER[] credentialParameters = new WEBAUTHN_COSE_CREDENTIAL_PARAMETER[2];

		// Windows versions without bEnablePrf get the equivalent hmac-secret extension instead.
		bool usePrfOption = apiVersion >= WEBAUTHN_API_VERSION_6;
		int hmacSecretRequested = 1;

		unsafe
		{
			WEBAUTHN_CREDENTIAL_ATTESTATION* attestation = null;

			fixed (char* relyingPartyIdPointer = relyingPartyId)
			fixed (char* relyingPartyNamePointer = relyingPartyName)
			fixed (char* userNamePointer = userName)
			fixed (char* credentialTypePointer = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY)
			fixed (char* hashAlgorithmPointer = WEBAUTHN_HASH_ALGORITHM_SHA_256)
			fixed (char* hmacSecretExtensionIdPointer = WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET)
			fixed (byte* userIdPointer = userId)
			fixed (byte* clientDataPointer = clientDataJson)
			fixed (byte* excludeCredentialIdPointer = excludeCredentialIdBuffer)
			fixed (WEBAUTHN_CREDENTIAL* excludeCredentialPointer = excludeCredentials)
			fixed (WEBAUTHN_COSE_CREDENTIAL_PARAMETER* credentialParameterPointer = credentialParameters)
			{
				FillWebAuthnCredentialDescriptors(excludeCredentialIds, excludeCredentialIdPointer, excludeCredentialPointer, credentialTypePointer);
				credentialParameterPointer[0] = new()
				{
					dwVersion = WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
					pwszCredentialType = credentialTypePointer,
					lAlg = WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256
				};
				credentialParameterPointer[1] = new()
				{
					dwVersion = WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
					pwszCredentialType = credentialTypePointer,
					lAlg = WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256
				};
				WEBAUTHN_RP_ENTITY_INFORMATION relyingParty = new()
				{
					dwVersion = WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
					pwszId = relyingPartyIdPointer,
					pwszName = relyingPartyNamePointer
				};
				WEBAUTHN_USER_ENTITY_INFORMATION user = new()
				{
					dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
					cbId = (uint)userId.Length,
					pbId = userIdPointer,
					pwszName = userNamePointer,
					pwszDisplayName = userNamePointer
				};
				WEBAUTHN_COSE_CREDENTIAL_PARAMETERS publicKeyCredentialParameters = new()
				{
					cCredentialParameters = (uint)credentialParameters.Length,
					pCredentialParameters = credentialParameterPointer
				};
				WEBAUTHN_CLIENT_DATA clientData = new()
				{
					dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
					cbClientDataJSON = (uint)clientDataJson.Length,
					pbClientDataJSON = clientDataPointer,
					pwszHashAlgId = hashAlgorithmPointer
				};
				WEBAUTHN_EXTENSION hmacSecretExtension = new()
				{
					pwszExtensionIdentifier = hmacSecretExtensionIdPointer,
					cbExtension = sizeof(int),
					pvExtension = &hmacSecretRequested
				};
				WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options = new()
				{
					dwVersion = GetWebAuthnMakeCredentialOptionsVersion(apiVersion),
					dwTimeoutMilliseconds = timeoutMilliseconds,
					CredentialList = new()
					{
						cCredentials = (uint)excludeCredentials.Length,
						pCredentials = excludeCredentialPointer
					},
					Extensions = usePrfOption ? default : new()
					{
						cExtensions = 1U,
						pExtensions = &hmacSecretExtension
					},
					dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
					bRequireResidentKey = 1,
					dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
					dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
					pCancellationId = cancellationId == Guid.Empty ? null : &cancellationId,
					bEnablePrf = usePrfOption ? 1 : 0
				};

				int hResult = NativeMethods.WebAuthNAuthenticatorMakeCredential(windowHandle, &relyingParty, &user, &publicKeyCredentialParameters, &clientData, &options, &attestation);
				// CA1508 is a false positive here: the analyzer assumes "attestation" is still null because it doesn't see that
				// WebAuthNAuthenticatorMakeCredential writes a Windows-allocated pointer through "&attestation".
#pragma warning disable CA1508
				try
				{
					if (hResult >= 0 && attestation is not null && attestation->cbCredentialId is > 0U and <= MaxWebAuthnCredentialIdSizeInBytes && attestation->pbCredentialId is not null)
					{
						credentialId = new ReadOnlySpan<byte>(attestation->pbCredentialId, (int)attestation->cbCredentialId).ToArray();
						usedTransport = attestation->dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3 ? attestation->dwUsedTransport : 0U;
					}

					return hResult;
				}
				finally
				{
					if (attestation is not null)
						NativeMethods.WebAuthNFreeCredentialAttestation(attestation);
				}
#pragma warning restore CA1508
			}
		}
	}

	/// <summary>
	/// Signs in with one of the allowed credentials, with user verification required, and evaluates the PRF extension with <paramref name="prfInput"/>.
	/// Windows hashes the PRF input with the "WebAuthn PRF" context exactly like browsers do.
	/// Blocks until the Windows Security prompt is finished, so it must not be called on the UI thread.
	/// The PRF output is copied into a pinned array that the caller must clear, and it is scrubbed from the Windows-owned buffer.
	/// Returns the HRESULT; the outputs are only filled when it succeeds.
	/// </summary>
	internal static int GetWebAuthnAssertion(
		IntPtr windowHandle,
		uint apiVersion,
		string relyingPartyId,
		byte[] clientDataJson,
		List<ReadOnlyMemory<byte>> allowCredentialIds,
		byte[] prfInput,
		uint timeoutMilliseconds,
		Guid cancellationId,
		out byte[] credentialId,
		out byte[]? prfOutput,
		out bool userVerified,
		out bool relyingPartyIdMatches)
	{
		credentialId = [];
		prfOutput = null;
		userVerified = false;
		relyingPartyIdMatches = false;
		byte[] allowCredentialIdBuffer = JoinWebAuthnCredentialIds(allowCredentialIds);
		WEBAUTHN_CREDENTIAL[] allowCredentials = new WEBAUTHN_CREDENTIAL[allowCredentialIds.Count];

		unsafe
		{
			WEBAUTHN_ASSERTION* assertion = null;

			fixed (char* relyingPartyIdPointer = relyingPartyId)
			fixed (char* credentialTypePointer = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY)
			fixed (char* hashAlgorithmPointer = WEBAUTHN_HASH_ALGORITHM_SHA_256)
			fixed (byte* clientDataPointer = clientDataJson)
			fixed (byte* allowCredentialIdPointer = allowCredentialIdBuffer)
			fixed (byte* prfInputPointer = prfInput)
			fixed (WEBAUTHN_CREDENTIAL* allowCredentialPointer = allowCredentials)
			{
				FillWebAuthnCredentialDescriptors(allowCredentialIds, allowCredentialIdPointer, allowCredentialPointer, credentialTypePointer);
				WEBAUTHN_CLIENT_DATA clientData = new()
				{
					dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
					cbClientDataJSON = (uint)clientDataJson.Length,
					pbClientDataJSON = clientDataPointer,
					pwszHashAlgId = hashAlgorithmPointer
				};

				// The PRF "eval" input that applies to whichever allowed credential the user picks.
				WEBAUTHN_HMAC_SECRET_SALT prfInputValue = new()
				{
					cbFirst = (uint)prfInput.Length,
					pbFirst = prfInputPointer
				};
				WEBAUTHN_HMAC_SECRET_SALT_VALUES prfInputs = new()
				{
					pGlobalHmacSalt = &prfInputValue
				};
				WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options = new()
				{
					dwVersion = GetWebAuthnGetAssertionOptionsVersion(apiVersion),
					dwTimeoutMilliseconds = timeoutMilliseconds,
					CredentialList = new()
					{
						cCredentials = (uint)allowCredentials.Length,
						pCredentials = allowCredentialPointer
					},
					dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
					dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
					pCancellationId = cancellationId == Guid.Empty ? null : &cancellationId,
					pHmacSecretSaltValues = &prfInputs
				};

				int hResult = NativeMethods.WebAuthNAuthenticatorGetAssertion(windowHandle, relyingPartyIdPointer, &clientData, &options, &assertion);
				// CA1508 is a false positive here: the analyzer assumes "assertion" is still null because it doesn't see that
				// WebAuthNAuthenticatorGetAssertion writes a Windows-allocated pointer through "&assertion".
#pragma warning disable CA1508
				try
				{
					if (hResult >= 0 && assertion is not null)
						ReadWebAuthnAssertion(assertion, relyingPartyId, out credentialId, out prfOutput, out userVerified, out relyingPartyIdMatches);

					return hResult;
				}
				finally
				{
					if (assertion is not null)
						NativeMethods.WebAuthNFreeAssertion(assertion);
				}
#pragma warning restore CA1508
			}
		}
	}

	private static unsafe void ReadWebAuthnAssertion(WEBAUTHN_ASSERTION* assertion, string relyingPartyId, out byte[] credentialId, out byte[]? prfOutput, out bool userVerified, out bool relyingPartyIdMatches)
	{
		credentialId = [];
		prfOutput = null;
		userVerified = false;
		relyingPartyIdMatches = false;
		WEBAUTHN_HMAC_SECRET_SALT* prfResult = assertion->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 ? assertion->pHmacSecret : null;
		try
		{
			uint credentialIdLength = assertion->Credential.cbId;
			if (credentialIdLength is 0U or > MaxWebAuthnCredentialIdSizeInBytes || assertion->Credential.pbId is null)
				return;

			credentialId = new ReadOnlySpan<byte>(assertion->Credential.pbId, (int)credentialIdLength).ToArray();

			// Authenticator data starts with the SHA-256 hash of the RP ID, followed by the flags byte.
			uint authenticatorDataLength = assertion->cbAuthenticatorData;
			if (authenticatorDataLength is >= WebAuthnAuthenticatorDataMinimumSizeInBytes and <= MaxWebAuthnBufferSizeInBytes && assertion->pbAuthenticatorData is not null)
			{
				ReadOnlySpan<byte> authenticatorData = new(assertion->pbAuthenticatorData, (int)authenticatorDataLength);
				Span<byte> expectedRelyingPartyIdHash = stackalloc byte[SHA256.HashSizeInBytes];
				_ = SHA256.HashData(Encoding.UTF8.GetBytes(relyingPartyId), expectedRelyingPartyIdHash);
				relyingPartyIdMatches = authenticatorData[..SHA256.HashSizeInBytes].SequenceEqual(expectedRelyingPartyIdHash);
				userVerified = (authenticatorData[SHA256.HashSizeInBytes] & WebAuthnAuthenticatorDataUserVerifiedFlag) != 0;
			}

			if (prfResult is not null && prfResult->cbFirst == WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH && prfResult->pbFirst is not null)
			{
				prfOutput = GC.AllocateUninitializedArray<byte>(WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH, pinned: true);
				new ReadOnlySpan<byte>(prfResult->pbFirst, WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH).CopyTo(prfOutput);
			}
		}
		finally
		{
			// Scrub the PRF secret from the Windows-owned buffers before WebAuthNFreeAssertion releases them.
			if (prfResult is not null)
			{
				ScrubWebAuthnBuffer(prfResult->pbFirst, prfResult->cbFirst);
				ScrubWebAuthnBuffer(prfResult->pbSecond, prfResult->cbSecond);
			}
		}
	}

	private static void ScrubWebAuthnBuffer(byte* buffer, uint length)
	{
		if (buffer is not null && length is > 0U and <= MaxWebAuthnBufferSizeInBytes)
			CryptographicOperations.ZeroMemory(new Span<byte>(buffer, (int)length));
	}

	private static byte[] JoinWebAuthnCredentialIds(List<ReadOnlyMemory<byte>> credentialIds)
	{
		int totalLength = 0;
		foreach (ReadOnlyMemory<byte> credentialId in CollectionsMarshal.AsSpan(credentialIds))
			totalLength = checked(totalLength + credentialId.Length);

		byte[] credentialIdBuffer = new byte[totalLength];
		int offset = 0;
		foreach (ReadOnlyMemory<byte> credentialId in CollectionsMarshal.AsSpan(credentialIds))
		{
			credentialId.Span.CopyTo(credentialIdBuffer.AsSpan(offset));
			offset += credentialId.Length;
		}

		return credentialIdBuffer;
	}

	private static unsafe void FillWebAuthnCredentialDescriptors(List<ReadOnlyMemory<byte>> credentialIds, byte* credentialIdBuffer, WEBAUTHN_CREDENTIAL* descriptors, char* credentialType)
	{
		int offset = 0;
		for (int index = 0; index < credentialIds.Count; index++)
		{
			int credentialIdLength = credentialIds[index].Length;
			descriptors[index] = new()
			{
				dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
				cbId = (uint)credentialIdLength,
				pbId = credentialIdBuffer + offset,
				pwszCredentialType = credentialType
			};
			offset += credentialIdLength;
		}
	}

	// Uses the newest option layout that both this code and the installed webauthn.dll understand.
	private static uint GetWebAuthnMakeCredentialOptionsVersion(uint apiVersion) => apiVersion switch
	{
		>= WEBAUTHN_API_VERSION_9 => 9U,
		WEBAUTHN_API_VERSION_8 => 8U,
		WEBAUTHN_API_VERSION_7 => 7U,
		WEBAUTHN_API_VERSION_6 => 6U,
		>= WEBAUTHN_API_VERSION_4 => 5U,
		WEBAUTHN_API_VERSION_3 => 4U,
		_ => 3U
	};

	private static uint GetWebAuthnGetAssertionOptionsVersion(uint apiVersion) => apiVersion switch
	{
		>= WEBAUTHN_API_VERSION_9 => 9U,
		WEBAUTHN_API_VERSION_8 => 8U,
		WEBAUTHN_API_VERSION_7 => 7U,
		>= WEBAUTHN_API_VERSION_4 => 6U,
		WEBAUTHN_API_VERSION_3 => 5U,
		_ => 4U
	};

}

#endregion
