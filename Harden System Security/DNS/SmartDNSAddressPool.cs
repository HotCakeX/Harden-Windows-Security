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
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;

namespace HardenSystemSecurity.DNS;

/// <summary>
/// Gives the source adapter a few additional local addresses while the Smart DNS is running, see <see cref="SmartDNSAddressSelector"/>.
///
/// The addresses are only an improvement, so no failure in here ever stops the Smart DNS. It runs with the address of the adapter alone in that case.
/// They are not persistent, they expire when they are not renewed, and Windows does not use them for the connections of this machine.
/// Every address is recorded in a file before it is added, so the ones that a terminated app left behind are found and removed by the next run.
/// </summary>
/// <remarks>
/// Verified on December 30, 2026 with <see cref="ExtraAddressCount"/> = 2 and <see cref="AddressLifetimeSeconds"/> = 600, by comparing the output of
/// "ipconfig /all" with the logs. The source adapter was a Wi-Fi adapter in a /24 subnet with an address from DHCP, the destination adapter was a VPN.
///
/// - Start: the addresses ending in .250 and .249 were ready about 7 and 13 seconds after the start, because they are acquired one after the other.
///   An address is displayed as Tentative until the duplicate address detection of Windows completes, then as Preferred. It is only used from then on.
/// - Coexistence with DHCP: DHCP stayed enabled, and the main address, its lease, the gateway and the DNS servers stayed the same in every test.
///   That confirms that adding addresses this way does not turn the adapter into a manually configured one.
/// - Stop, and closing the app normally: both addresses were gone right after it.
/// - Renewal: both addresses were still Preferred after 15 minutes, which is longer than their lifetime, so <see cref="TryKeepAddress"/> extends it.
/// - Termination in Task Manager, then a start within the lifetime: both addresses had stayed, and <see cref="RemoveLeftoverAddresses"/> removed them
///   (errorCode=0) before they were added again.
/// - Termination in Task Manager, then no start: both addresses were gone when checked 15 minutes later. Windows removed them without the app,
///   so the lifetime is what guarantees that nothing stays behind.
/// </remarks>
internal static partial class SmartDNSAddressPool
{
	private const int ExtraAddressCount = 2;

	/// <summary>
	/// The addresses that are tried before giving up until <see cref="AcquireRetryInterval"/> has passed.
	/// </summary>
	private const int MaximumCandidates = 12;

	/// <summary>
	/// The addresses at the end of a subnet that are never tried, because routers and manually configured devices often use them.
	/// </summary>
	private const int SkippedAddressesAtSubnetEnd = 4;

	/// <summary>
	/// Windows removes an address this long after its last renewal, which only happens when the app was terminated.
	/// </summary>
	private const uint AddressLifetimeSeconds = 600;

	private static readonly TimeSpan RenewalInterval = TimeSpan.FromSeconds(120);
	private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(15);
	private static readonly TimeSpan AcquireRetryInterval = TimeSpan.FromMinutes(5);

	/// <summary>
	/// How long Windows gets to find out that no other device uses a new address.
	/// </summary>
	private static readonly TimeSpan DuplicateDetectionTimeout = TimeSpan.FromSeconds(8);
	private static readonly TimeSpan DuplicateDetectionPollInterval = TimeSpan.FromMilliseconds(250);

	private const uint NoError = 0;
	private const uint ErrorGenFailure = 31;
	private const uint ErrorBadNetName = 67;
	private const uint ErrorObjectAlreadyExists = 5010;
	private const ushort AddressFamilyInterNetwork = 2;

	/// <summary>
	/// The file that lists the added addresses. Every line has the format "adapter ID|address".
	/// </summary>
	private static readonly string RecordFilePath = Path.Join(
		Directory.CreateDirectory(Microsoft.Windows.Storage.ApplicationData.GetDefault().TemporaryPath).FullName, "HardenSystemSecurity-SmartDNS-ExtraAddresses.txt");
	private static readonly Lock RecordLock = new();

	/// <summary>
	/// An address that was added, with the listeners that are using it.
	/// </summary>
	private sealed partial class ExtraAddress(IPAddress address) : IDisposable
	{
		internal readonly IPAddress Address = address;
		internal readonly CancellationTokenSource Cancellation = new();
		internal Task ServeTask = Task.CompletedTask;
		internal long RenewedTimestamp = Stopwatch.GetTimestamp();
		public void Dispose() => Cancellation.Dispose();
	}

	/// <summary>
	/// Adds the addresses and keeps them until the token is canceled, then removes them.
	/// The returned task never completes before that, whatever happens to the addresses.
	/// </summary>
	/// <param name="adapter">The source adapter.</param>
	/// <param name="serveAsync">Runs the listeners of an added address until its token is canceled.</param>
	/// <param name="cancellationToken">Canceled when the Smart DNS stops.</param>
	internal static async Task RunAsync(NetworkAdapterOption adapter, Func<IPAddress, CancellationToken, Task> serveAsync, CancellationToken cancellationToken)
	{
		List<ExtraAddress> extraAddresses = new(ExtraAddressCount);
		try
		{
			RemoveLeftoverAddresses(adapter);
			await MaintainAddressesAsync(adapter, extraAddresses, serveAsync, cancellationToken);
		}
		catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
		{
			// The Smart DNS is stopping.
		}
		catch (Exception exception)
		{
			SmartDNSEngine.WriteLine($"EXTRA ADDRESSES STOPPED error={exception.GetType().Name}:{exception.Message}; the Smart DNS continues with {adapter.Address} only");
		}
		finally
		{
			while (extraAddresses.Count != 0)
			{
				await ReleaseAddressAsync(adapter, extraAddresses, extraAddresses[^1], "stopped");
			}
		}
		await Task.Delay(Timeout.Infinite, cancellationToken);
	}

	/// <summary>
	/// Returns the addresses that this app added to any adapter, including the ones that a terminated app left behind.
	/// </summary>
	internal static HashSet<IPAddress> GetRecordedAddresses()
	{
		HashSet<IPAddress> addresses = [];
		foreach ((string _, IPAddress address) in ReadRecord())
		{
			_ = addresses.Add(address);
		}
		return addresses;
	}

	private static async Task MaintainAddressesAsync(
		NetworkAdapterOption adapter,
		List<ExtraAddress> extraAddresses,
		Func<IPAddress, CancellationToken, Task> serveAsync,
		CancellationToken cancellationToken)
	{
		uint? expectedPrefixOrigin = null;
		long lastFailedAcquireTimestamp = 0;
		while (true)
		{
			// The main address disappears for a while when the network disconnects or the PC sleeps.
			bool isMainAddressUsable = TryGetAddress(adapter, adapter.Address, out MIB_UNICASTIPADDRESS_ROW mainAddress) && IsPreferred(mainAddress);
			if (isMainAddressUsable)
			{
				expectedPrefixOrigin ??= mainAddress.PrefixOrigin;
				if (expectedPrefixOrigin != mainAddress.PrefixOrigin)
				{
					// Additional addresses must never affect how the adapter gets its own address, so nothing is added anymore when that changed.
					throw new InvalidOperationException("The configuration of the source adapter changed.");
				}
			}

			for (int index = extraAddresses.Count - 1; index >= 0; index--)
			{
				ExtraAddress extraAddress = extraAddresses[index];
				string? problem = null;
				if (!isMainAddressUsable)
				{
					problem = "source-adapter-has-no-address";
				}
				else if (extraAddress.ServeTask.IsCompleted)
				{
					// Another address would most likely fail in the same way, so the next one is not added right away.
					problem = $"listener-ended:{extraAddress.ServeTask.Exception?.InnerException?.Message}";
					lastFailedAcquireTimestamp = Stopwatch.GetTimestamp();
				}
				else if (!TryKeepAddress(adapter, extraAddress))
				{
					problem = "address-lost-or-used-by-another-device";
				}
				if (problem is not null)
				{
					await ReleaseAddressAsync(adapter, extraAddresses, extraAddress, problem);
				}
			}

			if (isMainAddressUsable && extraAddresses.Count < ExtraAddressCount &&
				(lastFailedAcquireTimestamp == 0 || Stopwatch.GetElapsedTime(lastFailedAcquireTimestamp) >= AcquireRetryInterval))
			{
				if (await AcquireAddressAsync(adapter, mainAddress.OnLinkPrefixLength, extraAddresses, cancellationToken) is ExtraAddress acquiredAddress)
				{
					// The listeners are bound when the call returns, so the address is only used in answers when it can be connected to.
					acquiredAddress.ServeTask = serveAsync(acquiredAddress.Address, acquiredAddress.Cancellation.Token);
					if (!acquiredAddress.ServeTask.IsCompleted)
					{
						PublishAddresses(extraAddresses);
						SmartDNSEngine.WriteLine($"EXTRA ADDRESS READY address={acquiredAddress.Address} adapter={adapter.Name}");
					}

					// The main address is checked again before another address is added.
					continue;
				}
				if (lastFailedAcquireTimestamp == 0)
				{
					SmartDNSEngine.WriteLine($"EXTRA ADDRESS UNAVAILABLE adapter={adapter.Name} addressesInUse={extraAddresses.Count}; the Smart DNS continues without another one");
				}
				lastFailedAcquireTimestamp = Stopwatch.GetTimestamp();
			}
			await Task.Delay(CheckInterval, cancellationToken);
		}
	}

	/// <summary>
	/// Adds one free address to the adapter. Returns null when none could be added.
	/// The address is in the list from the moment it exists, so it is released however this method ends.
	/// </summary>
	private static async Task<ExtraAddress?> AcquireAddressAsync(NetworkAdapterOption adapter, int prefixLength, List<ExtraAddress> extraAddresses, CancellationToken cancellationToken)
	{
		foreach (IPAddress candidate in GetCandidateAddresses(adapter.Address, prefixLength))
		{
			cancellationToken.ThrowIfCancellationRequested();

			// An address that the adapter already has was not added by this run, or it is in use already.
			// The network is asked on another thread, because Windows cannot be interrupted while it waits for an answer, and the app may be closing.
			if (TryGetAddress(adapter, candidate, out _) ||
				await Task.Run(() => IsUsedByAnotherDevice(adapter.Address, candidate), CancellationToken.None).WaitAsync(cancellationToken))
			{
				continue;
			}
			cancellationToken.ThrowIfCancellationRequested();

			// The address is recorded first, so there is no moment at which it could be left behind unnoticed.
			UpdateRecord(adapter, candidate, true);
			uint result = CreateAddress(adapter, candidate, prefixLength);
			if (result != NoError)
			{
				UpdateRecord(adapter, candidate, false);
				if (result == ErrorObjectAlreadyExists)
				{
					continue;
				}
				SmartDNSEngine.WriteLine($"EXTRA ADDRESS NOT ADDED address={candidate} adapter={adapter.Name} errorCode={result}");
				return null;
			}

			ExtraAddress extraAddress = new(candidate);
			extraAddresses.Add(extraAddress);

			// Windows asks the network whether another device has the address before it can be used.
			long started = Stopwatch.GetTimestamp();
			while (Stopwatch.GetElapsedTime(started) < DuplicateDetectionTimeout)
			{
				if (!TryGetAddress(adapter, candidate, out MIB_UNICASTIPADDRESS_ROW row) || row.DadState == (uint)DuplicateAddressDetectionState.Duplicate)
				{
					break;
				}
				if (IsPreferred(row))
				{
					return extraAddress;
				}
				await Task.Delay(DuplicateDetectionPollInterval, cancellationToken);
			}
			await ReleaseAddressAsync(adapter, extraAddresses, extraAddress, "used-by-another-device");
		}
		return null;
	}

	/// <summary>
	/// Returns the addresses to try, from the end of the subnet, because routers usually assign addresses from its beginning.
	/// Only addresses that differ from the main address in the last number are used.
	/// </summary>
	internal static List<IPAddress> GetCandidateAddresses(IPAddress mainAddress, int prefixLength)
	{
		List<IPAddress> candidates = new(MaximumCandidates);
		if (prefixLength is < 8 or > 28)
		{
			// The subnet is too small to take addresses from it, or its size is not known.
			return candidates;
		}
		uint hostMask = uint.MaxValue >> Math.Max(prefixLength, 24);
		uint main = BinaryPrimitives.ReadUInt32BigEndian(mainAddress.GetAddressBytes());
		uint lastAddress = main | hostMask;
		uint firstAddress = main & ~hostMask;

		// The first address of a subnet is its own, and the second one is usually the router.
		for (uint address = lastAddress - SkippedAddressesAtSubnetEnd - 1; address > firstAddress + 1 && candidates.Count < MaximumCandidates; address--)
		{
			if (address != main)
			{
				byte[] bytes = new byte[4];
				BinaryPrimitives.WriteUInt32BigEndian(bytes, address);
				candidates.Add(new IPAddress(bytes));
			}
		}
		return candidates;
	}

	/// <summary>
	/// Asks the network for the owner of an address. It takes a few seconds when there is none.
	/// </summary>
	private static bool IsUsedByAnotherDevice(IPAddress mainAddress, IPAddress candidate)
	{
		uint physicalAddressLength = sizeof(ulong);
		uint result = NativeMethods.SendARP(ToNetworkOrder(candidate), ToNetworkOrder(mainAddress), out _, ref physicalAddressLength);

		// Only the results that mean that nobody answered make an address free. It is left alone after any other result.
		return result is not (ErrorBadNetName or ErrorGenFailure);
	}

	/// <summary>
	/// Extends the lifetime of an address when it is time for it. Returns false when the address cannot be used anymore.
	/// </summary>
	private static bool TryKeepAddress(NetworkAdapterOption adapter, ExtraAddress extraAddress)
	{
		if (!TryGetAddress(adapter, extraAddress.Address, out MIB_UNICASTIPADDRESS_ROW row) || !IsPreferred(row))
		{
			return false;
		}
		if (Stopwatch.GetElapsedTime(extraAddress.RenewedTimestamp) < RenewalInterval)
		{
			return true;
		}
		row.ValidLifetime = AddressLifetimeSeconds;
		row.PreferredLifetime = AddressLifetimeSeconds;
		if (NativeMethods.SetUnicastIpAddressEntry(in row) != NoError)
		{
			return false;
		}
		extraAddress.RenewedTimestamp = Stopwatch.GetTimestamp();
		return true;
	}

	/// <summary>
	/// Stops using an address, ends its listeners and removes it from the adapter.
	/// </summary>
	private static async Task ReleaseAddressAsync(NetworkAdapterOption adapter, List<ExtraAddress> extraAddresses, ExtraAddress extraAddress, string reason)
	{
		_ = extraAddresses.Remove(extraAddress);
		PublishAddresses(extraAddresses);
		await extraAddress.Cancellation.CancelAsync();
		try
		{
			await extraAddress.ServeTask;
		}
		catch (Exception)
		{
			// The listeners ended with their cancellation or with the failure that is the reason for the release.
		}
		extraAddress.Dispose();
		uint result = DeleteAddress(adapter, extraAddress.Address);
		SmartDNSEngine.WriteLine($"EXTRA ADDRESS REMOVED address={extraAddress.Address} adapter={adapter.Name} reason={reason} errorCode={result}");

		// An address that could not be removed stays recorded, so the next run tries it again.
		if (!TryGetAddress(adapter, extraAddress.Address, out _))
		{
			UpdateRecord(adapter, extraAddress.Address, false);
		}
	}

	/// <summary>
	/// Removes the addresses of this adapter that a terminated app left behind.
	/// Only an address that is recorded and still looks exactly like one of this app is removed. An address that somebody else added
	/// later does not expire, or it is used for the connections of this machine.
	/// </summary>
	private static void RemoveLeftoverAddresses(NetworkAdapterOption adapter)
	{
		foreach ((string adapterId, IPAddress address) in ReadRecord())
		{
			if (!string.Equals(adapterId, adapter.Id, StringComparison.OrdinalIgnoreCase))
			{
				continue;
			}
			if (!address.Equals(adapter.Address) && TryGetAddress(adapter, address, out MIB_UNICASTIPADDRESS_ROW row) &&
				row.SkipAsSource != 0 && row.PrefixOrigin != (uint)PrefixOrigin.Dhcp && row.ValidLifetime <= AddressLifetimeSeconds)
			{
				uint result = DeleteAddress(adapter, address);
				SmartDNSEngine.WriteLine($"EXTRA ADDRESS REMOVED address={address} adapter={adapter.Name} reason=left-behind-by-a-previous-run errorCode={result}");
				if (result != NoError)
				{
					continue;
				}
			}
			UpdateRecord(adapter, address, false);
		}
	}

	/// <summary>
	/// Makes the addresses whose listeners are running available for answers.
	/// </summary>
	private static void PublishAddresses(List<ExtraAddress> extraAddresses)
	{
		List<IPAddress> addresses = new(extraAddresses.Count);
		foreach (ExtraAddress extraAddress in extraAddresses)
		{
			if (!extraAddress.ServeTask.IsCompleted)
			{
				addresses.Add(extraAddress.Address);
			}
		}
		SmartDNSAddressSelector.SetExtraAddresses(addresses);
	}

	private static bool TryGetAddress(NetworkAdapterOption adapter, IPAddress address, out MIB_UNICASTIPADDRESS_ROW row)
	{
		row = CreateRow(adapter, address);
		return NativeMethods.GetUnicastIpAddressEntry(ref row) == NoError;
	}

	private static uint CreateAddress(NetworkAdapterOption adapter, IPAddress address, int prefixLength)
	{
		MIB_UNICASTIPADDRESS_ROW row = CreateRow(adapter, address);
		row.OnLinkPrefixLength = (byte)prefixLength;
		row.ValidLifetime = AddressLifetimeSeconds;
		row.PreferredLifetime = AddressLifetimeSeconds;

		// The connections of this machine never use the address, and it is not registered in DNS.
		row.SkipAsSource = 1;
		return NativeMethods.CreateUnicastIpAddressEntry(in row);
	}

	private static uint DeleteAddress(NetworkAdapterOption adapter, IPAddress address)
	{
		MIB_UNICASTIPADDRESS_ROW row = CreateRow(adapter, address);
		return NativeMethods.DeleteUnicastIpAddressEntry(in row);
	}

	private static MIB_UNICASTIPADDRESS_ROW CreateRow(NetworkAdapterOption adapter, IPAddress address)
	{
		NativeMethods.InitializeUnicastIpAddressEntry(out MIB_UNICASTIPADDRESS_ROW row);
		row.Address.Family = AddressFamilyInterNetwork;
		row.Address.Ipv4Address = ToNetworkOrder(address);
		row.InterfaceIndex = (uint)adapter.InterfaceIndex;
		return row;
	}

	private static bool IsPreferred(in MIB_UNICASTIPADDRESS_ROW row) => row.DadState == (uint)DuplicateAddressDetectionState.Preferred;

	/// <summary>
	/// The number whose bytes in memory are the bytes of the address in their written order. Every supported architecture is little endian.
	/// </summary>
	private static uint ToNetworkOrder(IPAddress address) => BinaryPrimitives.ReadUInt32LittleEndian(address.GetAddressBytes());

	/// <summary>
	/// Adds an address to the record or removes it. Only a failure to add it is reported to the caller, because the address must not be used then.
	/// </summary>
	private static void UpdateRecord(NetworkAdapterOption adapter, IPAddress address, bool isAdded)
	{
		lock (RecordLock)
		{
			List<(string AdapterId, IPAddress Address)> entries = ReadRecord();
			_ = entries.RemoveAll(entry => string.Equals(entry.AdapterId, adapter.Id, StringComparison.OrdinalIgnoreCase) && entry.Address.Equals(address));
			if (isAdded)
			{
				entries.Add((adapter.Id, address));
			}
			List<string> lines = new(entries.Count);
			foreach ((string adapterId, IPAddress entryAddress) in entries)
			{
				lines.Add($"{adapterId}|{entryAddress}");
			}
			try
			{
				if (lines.Count == 0)
				{
					File.Delete(RecordFilePath);
				}
				else
				{
					File.WriteAllLines(RecordFilePath, lines);
				}
			}
			catch (Exception exception) when (!isAdded && exception is IOException or UnauthorizedAccessException)
			{
				// The entry stays, and the next run finds out that its address does not exist anymore.
			}
		}
	}

	private static List<(string AdapterId, IPAddress Address)> ReadRecord()
	{
		List<(string AdapterId, IPAddress Address)> entries = [];
		lock (RecordLock)
		{
			try
			{
				if (File.Exists(RecordFilePath))
				{
					foreach (string line in File.ReadAllLines(RecordFilePath))
					{
						int separator = line.IndexOf('|', StringComparison.Ordinal);
						if (separator > 0 && IPAddress.TryParse(line.AsSpan(separator + 1), out IPAddress? address))
						{
							entries.Add((line[..separator], address));
						}
					}
				}
			}
			catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
			{
				// Without the record, addresses that were left behind are removed by Windows when they expire.
			}
		}
		return entries;
	}
}
