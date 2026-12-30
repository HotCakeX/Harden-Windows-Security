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
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace HardenSystemSecurity.DNS;

/// <summary>
/// Decides which local address of this machine a device's DNS query is answered with.
///
/// Browsers send the requests for a host over a connection that they already have to another host when both names have the same address
/// and the certificate of that connection covers both names. This machine is the address of every host, so a request could reach the server
/// of the other host, which answers it with an error page. Hosts that could share a certificate are therefore answered with different local addresses.
/// When every address is taken, the one that was not used for the longest time is chosen. The idle connections that are in the way there are closed,
/// and the browser opens a new connection for the host.
///
/// Every local address relays every host, so the choice never decides whether a host can be reached.
/// </summary>
internal static partial class SmartDNSAddressSelector
{
	/// <summary>
	/// Browsers keep using an answer for up to a minute, even when its time to live is shorter. A host can connect to the address in its answer
	/// without another query during that time, so the address counts as taken even without a connection.
	/// </summary>
	private static readonly TimeSpan RememberedAnswerTime = TimeSpan.FromSeconds(60);

	/// <summary>
	/// Only connections that transferred nothing for this long are closed, so that no running transfer is interrupted.
	/// </summary>
	private static readonly TimeSpan IdleTimeBeforeClosing = TimeSpan.FromSeconds(5);

	/// <summary>
	/// A connection whose last data came from the device is waiting for the answer of the server, so it counts as active for this long.
	/// </summary>
	private static readonly TimeSpan ServerResponseTime = TimeSpan.FromSeconds(60);

	/// <summary>
	/// The queries for the address and the HTTPS record of a host arrive in any order. Until this time has passed, a host of a domain
	/// that a browser uses is treated like a host of the browser, although its HTTPS query did not arrive yet.
	/// </summary>
	private static readonly TimeSpan QueryPairTime = TimeSpan.FromSeconds(2);

	/// <summary>
	/// A host without connections can be forgotten after this long. It is remembered again with the device's next query.
	/// </summary>
	private static readonly TimeSpan HostLifetime = TimeSpan.FromMinutes(30);

	/// <summary>
	/// The hosts that are remembered per device before the ones without connections are forgotten.
	/// </summary>
	private const int MaximumHostsPerClient = 1024;

	/// <summary>
	/// Guards everything below.
	/// </summary>
	private static readonly Lock StateLock = new();

	/// <summary>
	/// The addresses that relay connections at the moment. The first one is the address of the source adapter.
	/// </summary>
	private static IPAddress[] LocalAddresses = [];

	private static readonly Dictionary<IPAddress, Dictionary<string, HostState>> Clients = [];

	/// <summary>
	/// Forgets everything about the previous run.
	/// </summary>
	internal static void Reset(IPAddress mainAddress)
	{
		lock (StateLock)
		{
			Clients.Clear();
			LocalAddresses = [mainAddress];
		}
	}

	/// <summary>
	/// Replaces the additional local addresses that can be used in answers.
	/// </summary>
	internal static void SetExtraAddresses(List<IPAddress> extraAddresses)
	{
		lock (StateLock)
		{
			LocalAddresses = [LocalAddresses[0], .. extraAddresses];
		}
	}

	/// <summary>
	/// Returns the local address for the answer to a device's query.
	/// </summary>
	/// <param name="client">The device that sent the query.</param>
	/// <param name="host">The queried name.</param>
	/// <param name="isHttpsQuery">
	/// Whether the query is for the HTTPS record. Browsers send them, unlike the system services of an OS.
	/// Only connections to hosts that were queried like this are ever closed.
	/// </param>
	/// <param name="serverAddresses">The real addresses of the host if they are known already, otherwise empty.</param>
	/// <param name="connectionsWereClosed">Whether connections of the device were closed to make room for the host.</param>
	internal static IPAddress SelectAddress(IPAddress client, string host, bool isHttpsQuery, IPAddress[] serverAddresses, out bool connectionsWereClosed)
	{
		IPAddress selectedAddress;
		List<RelayedConnection> connectionsToClose = [];
		bool conflictRemains = false;
		lock (StateLock)
		{
			long now = Stopwatch.GetTimestamp();
			Dictionary<string, HostState> hosts = GetHosts(client);
			HostState state = GetHostState(hosts, host, now);
			state.LastQueryTimestamp = now;
			state.IsUsedByBrowser |= isHttpsQuery;
			if (serverAddresses.Length != 0)
			{
				state.ServerAddresses = serverAddresses;
			}

			// The address of the last answer is kept while nothing is in the way, so the answers for a host stay the same.
			int currentIndex = Math.Max(0, Array.IndexOf(LocalAddresses, state.Address));
			selectedAddress = LocalAddresses[currentIndex];

			// A browser that has a connection to the host uses that one.
			if (state.Connections.Count == 0)
			{
				bool isBrowserDomain = state.IsUsedByBrowser || IsDomainUsedByBrowser(hosts, state);
				long oldestActivity = long.MaxValue;
				for (int offset = 0; offset < LocalAddresses.Length && oldestActivity != 0; offset++)
				{
					// The current address is checked first, then the others in their order.
					IPAddress candidate = LocalAddresses[offset == 0 ? currentIndex : offset <= currentIndex ? offset - 1 : offset];
					List<RelayedConnection> conflicts = [];
					long lastActivity = FindConflicts(hosts, state, candidate, isBrowserDomain, now, conflicts);
					if (lastActivity < oldestActivity)
					{
						// Without any activity nothing is in the way, otherwise the least recently used address is the best choice.
						oldestActivity = lastActivity;
						selectedAddress = candidate;
						connectionsToClose = conflicts;
					}
				}

				if (connectionsToClose.Count != 0)
				{
					conflictRemains = state.IsUsedByBrowser && Stopwatch.GetElapsedTime(oldestActivity, now) < IdleTimeBeforeClosing;
					if (conflictRemains || !state.IsUsedByBrowser)
					{
						connectionsToClose = [];
					}
				}

				// The connections stop counting right away, although their relays end a moment later.
				foreach (RelayedConnection connection in connectionsToClose)
				{
					_ = connection.Host?.Connections.Remove(connection);
				}
			}
			state.Address = selectedAddress;
		}

		// Sockets and the log are used without holding the lock.
		foreach (RelayedConnection connection in connectionsToClose)
		{
			SmartDNSEngine.WriteLine($"CONNECTION #{connection.ConnectionId} CLOSING IDLE CONNECTION client={client} destination={connection.Host?.Name} local={selectedAddress} reason=address-needed-for-{host}");
			connection.CloseClientSide();
		}
		if (conflictRemains)
		{
			SmartDNSEngine.WriteLine($"SHARED ADDRESS client={client} host={host} local={selectedAddress} reason=every-address-has-an-active-connection-of-the-same-domain");
		}
		connectionsWereClosed = connectionsToClose.Count != 0;
		return selectedAddress;
	}

	/// <summary>
	/// Registers a relayed connection until it is disposed.
	/// Connections without TLS are not remembered, because browsers never use them for another host.
	/// </summary>
	internal static RelayedConnection Register(long connectionId, IPAddress client, string host, IPAddress[] serverAddresses, Socket clientSocket, bool tls)
	{
		RelayedConnection connection = new(connectionId, clientSocket);
		if (tls)
		{
			lock (StateLock)
			{
				HostState state = GetHostState(GetHosts(client), host, Stopwatch.GetTimestamp());
				if (serverAddresses.Length != 0)
				{
					state.ServerAddresses = serverAddresses;
				}
				state.Connections.Add(connection);
				connection.Host = state;
			}
		}
		return connection;
	}

	/// <summary>
	/// Finds what is in the way of a host at a local address. Returns the time of its last activity, or 0 when nothing is in the way.
	/// Must be called while <see cref="StateLock"/> is held.
	/// </summary>
	private static long FindConflicts(Dictionary<string, HostState> hosts, HostState state, IPAddress localAddress, bool isBrowserDomain, long now, List<RelayedConnection> conflicts)
	{
		long lastActivity = 0;
		foreach (HostState other in hosts.Values)
		{
			if (ReferenceEquals(other, state) || !CanShareCertificate(other, state) || HaveCommonServer(other, state))
			{
				continue;
			}
			TimeSpan timeSinceQuery = Stopwatch.GetElapsedTime(other.LastQueryTimestamp, now);
			if (!other.IsUsedByBrowser)
			{
				// The connections of such a host are never in the way, so they are never closed.
				if (isBrowserDomain && timeSinceQuery < QueryPairTime && localAddress.Equals(other.Address))
				{
					lastActivity = Math.Max(lastActivity, other.LastQueryTimestamp);
				}
				continue;
			}
			bool isInTheWay = localAddress.Equals(other.Address) && timeSinceQuery < RememberedAnswerTime;
			foreach (RelayedConnection connection in other.Connections)
			{
				if (localAddress.Equals(connection.LocalAddress))
				{
					lastActivity = Math.Max(lastActivity, connection.GetLastActivity(now));
					conflicts.Add(connection);
					isInTheWay = true;
				}
			}
			if (isInTheWay)
			{
				lastActivity = Math.Max(lastActivity, other.LastQueryTimestamp);
			}
		}
		return lastActivity;
	}

	/// <summary>
	/// Whether a browser of the device uses another host of the same domain.
	/// Must be called while <see cref="StateLock"/> is held.
	/// </summary>
	private static bool IsDomainUsedByBrowser(Dictionary<string, HostState> hosts, HostState state)
	{
		foreach (HostState other in hosts.Values)
		{
			if (other.IsUsedByBrowser && CanShareCertificate(other, state))
			{
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Whether one certificate could cover both hosts. Certificates are encrypted on their way to the device, so this is decided by the names:
	/// a wildcard name covers the hosts directly under a domain, and usually comes with the domain itself.
	/// </summary>
	private static bool CanShareCertificate(HostState first, HostState second) =>
		(first.ParentDomain.Length != 0 &&
			(string.Equals(first.ParentDomain, second.ParentDomain, StringComparison.OrdinalIgnoreCase) || string.Equals(first.ParentDomain, second.Name, StringComparison.OrdinalIgnoreCase))) ||
		(second.ParentDomain.Length != 0 && string.Equals(first.Name, second.ParentDomain, StringComparison.OrdinalIgnoreCase));

	/// <summary>
	/// Whether both hosts are known to live on the same server, which answers the requests for both of them on one connection.
	/// </summary>
	private static bool HaveCommonServer(HostState first, HostState second)
	{
		foreach (IPAddress address in first.ServerAddresses)
		{
			if (Array.IndexOf(second.ServerAddresses, address) >= 0)
			{
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Must be called while <see cref="StateLock"/> is held.
	/// </summary>
	private static Dictionary<string, HostState> GetHosts(IPAddress client)
	{
		if (!Clients.TryGetValue(client, out Dictionary<string, HostState>? hosts))
		{
			hosts = new(StringComparer.OrdinalIgnoreCase);
			Clients[client] = hosts;
		}
		return hosts;
	}

	/// <summary>
	/// Must be called while <see cref="StateLock"/> is held.
	/// </summary>
	private static HostState GetHostState(Dictionary<string, HostState> hosts, string host, long now)
	{
		if (!hosts.TryGetValue(host, out HostState? state))
		{
			if (hosts.Count >= MaximumHostsPerClient)
			{
				ForgetUnusedHosts(hosts, now);
			}
			state = new HostState(host) { LastQueryTimestamp = now };
			hosts[host] = state;
		}
		return state;
	}

	/// <summary>
	/// Forgets the hosts without connections that were not queried for a long time, or all of the hosts without connections when that is not enough.
	/// Must be called while <see cref="StateLock"/> is held.
	/// </summary>
	private static void ForgetUnusedHosts(Dictionary<string, HostState> hosts, long now)
	{
		foreach (KeyValuePair<string, HostState> entry in hosts)
		{
			if (entry.Value.Connections.Count == 0 && Stopwatch.GetElapsedTime(entry.Value.LastQueryTimestamp, now) >= HostLifetime)
			{
				_ = hosts.Remove(entry.Key);
			}
		}
		if (hosts.Count < MaximumHostsPerClient)
		{
			return;
		}
		foreach (KeyValuePair<string, HostState> entry in hosts)
		{
			if (entry.Value.Connections.Count == 0)
			{
				_ = hosts.Remove(entry.Key);
			}
		}
	}

	/// <summary>
	/// What is known about a host that a device uses.
	/// </summary>
	internal sealed class HostState(string name)
	{
		internal readonly string Name = name;

		/// <summary>
		/// The name without its first label, which is the domain that a wildcard certificate name would have to carry to cover the host.
		/// It is empty for a root domain such as example.com, because no certificate covers everything under com.
		/// </summary>
		internal readonly string ParentDomain = DnsDomainLog.GetRootDomain(name).Length == name.Length ? string.Empty : name[(name.IndexOf('.', StringComparison.Ordinal) + 1)..];

		/// <summary>
		/// The local address in the last answer, or null before the first one.
		/// </summary>
		internal IPAddress? Address;

		internal IPAddress[] ServerAddresses = [];
		internal bool IsUsedByBrowser;
		internal long LastQueryTimestamp;
		internal readonly List<RelayedConnection> Connections = [];
	}

	/// <summary>
	/// A connection of a device that is being relayed.
	/// </summary>
	internal sealed partial class RelayedConnection : IDisposable
	{
		private readonly Socket ClientSocket;
		private long LastActivityTimestamp = Stopwatch.GetTimestamp();
		private int PendingWrites;
		private volatile bool IsWaitingForServer;

		internal readonly long ConnectionId;

		/// <summary>
		/// The local address that the device connected to.
		/// </summary>
		internal readonly IPAddress? LocalAddress;

		/// <summary>
		/// The host of the connection, or null when the connection is not remembered.
		/// </summary>
		internal HostState? Host;

		internal RelayedConnection(long connectionId, Socket clientSocket)
		{
			ConnectionId = connectionId;
			ClientSocket = clientSocket;
			LocalAddress = (clientSocket.LocalEndPoint as IPEndPoint)?.Address;
		}

		/// <summary>
		/// Tells that data is about to be delivered. A connection with a slow receiver counts as active for as long as the delivery takes.
		/// </summary>
		internal void ReportWriteStarted() => Interlocked.Increment(ref PendingWrites);

		/// <summary>
		/// Tells that the data was delivered.
		/// </summary>
		/// <param name="toServer">Whether the data came from the device.</param>
		internal void ReportWriteCompleted(bool toServer)
		{
			IsWaitingForServer = toServer;
			Volatile.Write(ref LastActivityTimestamp, Stopwatch.GetTimestamp());
			_ = Interlocked.Decrement(ref PendingWrites);
		}

		internal long GetLastActivity(long now)
		{
			long lastActivity = Volatile.Read(ref LastActivityTimestamp);
			return Volatile.Read(ref PendingWrites) != 0 || (IsWaitingForServer && Stopwatch.GetElapsedTime(lastActivity, now) < ServerResponseTime) ? now : lastActivity;
		}

		/// <summary>
		/// Tells the device that the connection ends, like a server does with an idle connection. The device closes its side, which ends the relay normally.
		/// </summary>
		internal void CloseClientSide()
		{
			try
			{
				ClientSocket.Shutdown(SocketShutdown.Send);
			}
			catch (SocketException)
			{
				// The device disconnected at the same moment.
			}
			catch (ObjectDisposedException)
			{
				// The relay ended at the same moment.
			}
		}

		public void Dispose()
		{
			lock (StateLock)
			{
				_ = Host?.Connections.Remove(this);
			}
		}
	}
}
