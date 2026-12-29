# Windows Networking | Harden System Security

<p align="center"><img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Readme%20Categories/Windows%20Networking/Windows%20Networking.png" alt="Windows Networking - Harden Windows Security GitHub repository" width="500"></p>

## Security Measures

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> [Disables NetBIOS over TCP/IP](https://learn.microsoft.com/windows-hardware/customize/desktop/unattend/microsoft-windows-netbt-interfaces-interface-netbiosoptions) on all network interfaces.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Disables Smart Multi-Homed Name Resolution because it uses NetBIOS and LLMNR, [protocols that shouldn't be used](https://techcommunity.microsoft.com/t5/networking-blog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/bc-p/3644260/highlight/true#M515) anymore. <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/green-verification.gif" width="15" alt="Rotating green checkmark denoting CSP"> [CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution)

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/magenta-verification.gif" width="25" alt="Rotating pink checkmark denoting registry or cmdlet"> Disables [LMHOSTS lookup protocol](https://learn.microsoft.com/openspecs/windows_protocols/ms-nbte/bec3913a-c359-4e6f-8c7e-40c2f43f546b#gt_5f0744c1-5105-4e4a-b71c-b9c7ecaed910) on all network adapters, legacy feature that's not used anymore.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Disables [Printing over HTTP](https://learn.microsoft.com/troubleshoot/windows-server/printing/manage-connect-printers-use-web-browser) because HTTP is not encrypted and it's an old feature that's not used anymore. <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/green-verification.gif" width="15" alt="Rotating green checkmark denoting CSP"> [CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-connectivity?WT.mc_id=Portal-fx#diableprintingoverhttp)

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Clears all the entries in [Remotely accessible registry paths](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-remotely-accessible-registry-paths).

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Clears all the entries in [Remotely accessible registry paths and subpaths](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-remotely-accessible-registry-paths-and-subpaths).

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Sets the minimum required SMB version for [**Client**](https://learn.microsoft.com/windows-server/storage/file-server/manage-smb-dialects?tabs=group-policy#smb-client) to `3.1.1` which is the latest available version at the moment and was introduced years ago with Windows 10.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Sets the minimum required SMB version for [**Server**](https://learn.microsoft.com/windows-server/storage/file-server/manage-smb-dialects?tabs=group-policy#smb-server) to `3.1.1` which is the latest available version at the moment and was introduced years ago with Windows 10.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/discord-verify-gradient.gif" width="25" alt="Rotating green checkmark denoting Subcategory"> Blocks NTLM completely. This sub-category applies the following 4 policies:

   * [For SMB](https://techcommunity.microsoft.com/t5/storage-at-microsoft/smb-ntlm-blocking-now-supported-in-windows-insider/ba-p/3916206).

   * [For all incoming connections](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic).

   * [For all outgoing connections](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers). - **This can prevent you from using RDP (Remote Desktop) remotely via IP address which is insecure as it needs public exposed ports and uses NTLM.** You can use Quick Assist or [Bastion for Azure VMs](https://github.com/HotCakeX/Harden-Windows-Security/wiki/How-to-Securely-Connect-to-Azure-VMs-and-Use-RDP#bastion) which are more secure alternatives. Local RDP such as for Hyper-V enhanced session is not affected.

   * Disables the RPC Endpoint Mapper Client Authentication policy. <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/green-verification.gif" width="15" alt="Rotating green checkmark denoting CSP"> [CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-remoteprocedurecall#rpcendpointmapperclientauthentication). It is [recommended to be disabled](https://learn.microsoft.com/windows-server/security/rpc-interface-restrict) when NTLM is completely blocked.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> [Requires encryption](https://learn.microsoft.com/windows-server/storage/file-server/configure-smb-client-require-encryption) for SMB client/workstation.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/magenta-verification.gif" width="25" alt="Rotating pink checkmark denoting registry or cmdlet"> [Enables encryption](https://learn.microsoft.com/windows-server/storage/file-server/smb-security) for SMB Server. Its status can be checked using the following PowerShell command: `(get-SmbServerConfiguration).EncryptData`. If the returned value is `$True` then SMB Encryption is turned on.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Enables [QUIC](https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic) for SMB Client.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Enables [QUIC](https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic) for SMB Server.

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Configures the Cipher Suites from the default value of `AES_128_GCM,AES_128_CCM,AES_256_GCM,AES_256_CCM` to `AES_256_GCM,AES_256_CCM,AES_128_GCM,AES_128_CCM` for the SMB Client. <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/green-verification.gif" width="15" alt="Rotating green checkmark denoting CSP"> [CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-lanmanworkstation#pol_ciphersuiteorder)

<br>

- <img src="https://raw.githubusercontent.com/HotCakeX/Harden-Windows-Security/main/images/Gifs/bluemark.gif" width="25" alt="Blue Check mark denoting Group Policy"> Configures the Cipher Suites from the default value of `AES_128_GCM,AES_128_CCM,AES_256_GCM,AES_256_CCM` to `AES_256_GCM,AES_256_CCM,AES_128_GCM,AES_128_CCM` for the SMB Server. <img src="https://raw.githubusercontent.com/HotCakeX/.github/main/Pictures/Gifs/green-verification.gif" width="15" alt="Rotating green checkmark denoting CSP"> [CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-lanmanserver#pol_ciphersuiteorder)

<br>

## Network Connections

<div align="center">

<img src="https://github.com/HotCakeX/.github/blob/main/Pictures/PNG%20and%20JPG/Network%20Connections%20Tab%20in%20the%20Windows%20Networking%20Page%20of%20HSS%20App.png?raw=true" alt="Network Connections screenshot" />

</div>

<br>

Your PC is talking to the outside world right now, even if you are not touching it. **Network Connections** brings that hidden activity into view. See which programs are online, which countries they reach, how much they send and receive, and even the links they download from, live and on one screen.

It turns questions that are usually hard to answer into a quick look:

- **What is using my Internet?** Sort the processes by **Most data** and the heaviest users rise to the top, with their live speeds next to them.
- **Where does this program connect to?** Select it, and the world map shows its countries.
- **Where is this download really coming from?** Turn on [Web Requests](#web-requests) and see the actual link, ready to open or copy.
- **Why is something talking to that country?** Select the country on the map to see the exact connections behind it, each with its process ID.
- **How do I make it stop?** Close a single connection, end the process behind it, or block the program in Windows Firewall from the same screen with one click/tap, without writing a single rule yourself.

To begin, run Harden System Security as administrator and open the **Network Connections** tab. Monitoring starts by itself. To bring the map to life, download the country data once from the **Options** menu.

Monitoring covers TCP and UDP and uses Windows IP Helper and Event Tracing for Windows (ETW). It starts when you open the tab for the first time and continues in the background when you switch to another tab or page.

Use the **Start** and **Stop** buttons next to the tabs to control the monitoring. **Stop** also clears the collected connections, totals and web requests from memory. Closing the app stops the monitoring too.

Select a process to see its endpoints on the map, or **All processes** to see the whole system. All running instances of the same executable path share one entry with their connections and totals combined. Use the search box above the list to find a process by name. Each entry and the details header show the number of listed connections. You can sort the processes by newest, name, number of connections or total data, and the connections by newest or total data. The order updates with the live values.

Found something you do not recognize? Select the **More options** (three dots) button of a process, or of any entry in the details. **Open location** selects the file in Explorer so you can take a closer look, and **Block via Firewall** blocks the executable in both directions with Windows Firewall rules in the Group Policy store. These rules apply to every instance of that executable path until you delete them in the [Windows Firewall](https://github.com/HotCakeX/Harden-Windows-Security/wiki/Windows-Firewall) page. Windows may not provide a path or icon for a protected or exited process.

The same button of a connection has two more options:

- **Disconnect** closes that TCP connection, over IPv4 or IPv6, and leaves the program running. The program can connect again right away, so use **Block via Firewall** to keep it offline. The option is not available for UDP, which has no connection to close, or for a connection that is already closed.
- **End process** immediately ends the process with the displayed PID. Other running instances of the same program are not affected. Windows does not allow ending some protected processes.

Each connection shows its process ID (PID), direction, protocol, state, country, endpoints, and sent and received traffic. The PID tells you which running instance of a program owns the connection, so you can find the same one in Task Manager. The list includes open TCP connections and traffic seen in the last 30 seconds. UDP has no handshake, so its direction is the first datagram observed.

The local endpoint also shows the name of the network adapter that its IP address belongs to, for example `192.168.1.20:50312 (Wi-Fi)`. The names are the same ones that Windows shows in its network settings. This makes it easy to see which connections use your VPN: traffic inside the tunnel shows the VPN adapter, while the connection of the VPN program to its server usually shows your Wi-Fi or Ethernet adapter. Addresses that do not belong to a specific adapter, such as `0.0.0.0`, `::` and multicast addresses, have no name next to them.

The monitor updates once per second. TCP states come directly from Windows:

| State | Meaning |
| --- | --- |
| Established | The connection is open and can carry data, even if it is idle. |
| SynSent, SynReceived | The connection is being opened. |
| CloseWait | The remote side closed the connection, but the local process has not closed its side yet. |
| FinWait1, FinWait2, Closing, LastAck | The connection is being closed. |
| Closed | The connection is no longer active. It stays listed for 30 seconds after it was last seen. |

UDP has no connection state. **Active** means traffic was seen in the latest update and **Recent** means it was seen earlier in the last 30 seconds.

Select **Options** next to the tabs to manage the country data and to change how connections are shown.

**Resolve domain names** is on by default. It shows the reverse DNS name of each non-local remote address next to its IP. It sends these addresses to Cloudflare (1.1.1.1) and Google (8.8.8.8) over encrypted DNS (DoH), so the lookups themselves appear in the list as Harden System Security connections. Turn it off to stop the lookups and show only IPs. Addresses without a reverse DNS record keep showing only the IP.

**Hide local connections** is on by default. It hides local endpoints, processes with only local connections, and local traffic from the totals. This includes loopback, private and link-local addresses, multicast and the active adapters' subnets. Turn it off to see the full session again.

### The Live World Map

IP addresses are just numbers until you see them on a map. Here, every country your PC talks to gets its own marker, with a line that connects it to your own country. When data moves, the line comes alive: gold pulses leave your PC and cyan pulses arrive. Start an update or open a website and watch it happen.

The map is made to be explored. Zoom in until a crowded region opens up, and when a country catches your eye, select it to see only the connections that go there. The markers need the country data, so download it first.

Select **Download country data** to save the IP database from [Official IANA IP Blocks](https://github.com/HotCakeX/Official-IANA-IP-blocks/tree/main/IANASources). **Refresh country data** replaces the local cache with up to date data. The **Options** menu shows the IP database size and time of the last successful download. **Open** opens the database location. **Clear** deletes the local IP database and removes country assignments from the monitor.

The gold marker uses the same public IP lookup as Home (Cloudflare, with AWS as a fallback) when country data is available. All address-to-country lookups happen locally. Gold and cyan pulses show sent and received traffic, respectively, *when Windows animations are enabled*.

The dark vector map uses [Natural Earth](https://www.naturalearthdata.com/) country boundaries and lakes. The map and its markers share the Natural Earth I projection. Markers represent IP **registration countries**, not physical device locations. VPNs, proxies, cloud services and allocation transfers can change what you see. Lines illustrate communication, not actual network routes. Private and unknown addresses have no map marker.

### Web Requests

A connection tells you who a program talks to. A web request tells you what it asked for. Turn on **Web requests** above the details, start a download in your browser or an app, and its link appears in the list. The same goes for the files that the Microsoft Store or Windows Update downloads in the background. Most programs also reveal how large each file is and whether the request succeeded.

People usually reach for a web debugging proxy to find this out. Here it is one button: no proxy to configure, no root certificate to trust, and no change to the programs you are watching. It works for HTTPS too.

Select a process to see only its addresses, search them, and sort them by first seen or size. The order stays live as new data arrives. Select an address to open it in the default browser, or use the copy button. The capture runs only while it is turned on and the monitoring runs.

This is possible because the addresses come from the web libraries themselves, through Event Tracing for Windows. What you see depends on the library that a program uses:

| Source | What you see |
| --- | --- |
| Programs that use WinHTTP, including many Windows services | Address, method, status, type and size |
| Programs that use WinINet | The same, once a request is complete |
| Chrome, Edge, WebView2 and other programs based on Chromium | The same |
| Firefox | Address only |

Repeated requests for the same address share one entry with a request count, because large downloads fetch one file in many parts. An entry can combine requests from several instances of a program, so it does not show a PID. The size is the sum of the sizes that the server announced. Browsers also report requests that they answer from their own cache.

### What Is Included

The monitor covers TCP and UDP over IPv4 and IPv6 for every process on Windows while the monitoring runs, including TCP connections that were already open. The following are **not** shown:

- From before the monitoring started in the Harden System Security app: UDP traffic, closed TCP connections and transferred bytes.
- UDP sockets that are open but have not sent or received anything.
- Protocols other than TCP and UDP, such as ICMP (ping).
- Traffic from WSL 2, Hyper-V virtual machines and containers, because it does not use the TCP and UDP sockets of the host.
- Connection attempts that are blocked or fail before the next update.
- Traffic of drivers and capture tools that bypass the Windows TCP/IP stack.

A process that starts and exits within about a second can appear as **Unknown**, because Windows no longer provides its path when the event arrives. Its connections and traffic are still listed.
