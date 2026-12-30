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

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace CommonCore.Interop;

/// <summary>
/// `GetLastSystemError` is basically a direct call of `GetLastError` or read of `errno`
/// whereas `SetLastError=true` adds marshalling logic which calls `GetLastSystemError` and then caches it via `SetLastPInvokeError`
/// that way it is preserved and no other call can overwrite it unless someone explicitly calls `SetLastPInvokeError` (which the next p/invoke labeled `SetLastError=true` would do).
///
/// Do not use "SetLastError = true" unless you need to get the last error via "Marshal.GetLastPInvokeError".
/// </summary>
internal static unsafe partial class NativeMethods
{
	/// <summary>
	/// https://learn.microsoft.com/windows/win32/procthread/process-creation-flags
	/// </summary>
	internal const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
	internal const uint SWP_NOSIZE = 0x0001;
	internal const uint SWP_NOMOVE = 0x0002;
	internal const uint SWP_NOACTIVATE = 0x0010;
	internal const uint ABM_NEW = 0x00000000;
	internal const uint ABM_REMOVE = 0x00000001;
	internal const uint ABN_FULLSCREENAPP = 0x00000002;
	internal const uint NIM_ADD = 0x00000000;
	internal const uint NIM_MODIFY = 0x00000001;
	internal const uint NIM_DELETE = 0x00000002;
	internal const uint NIM_SETVERSION = 0x00000004;
	internal const uint NIF_MESSAGE = 0x00000001;
	internal const uint NIF_ICON = 0x00000002;
	internal const uint NIF_TIP = 0x00000004;
	internal const uint NIF_SHOWTIP = 0x00000080;
	internal const uint NOTIFYICON_VERSION_4 = 4;
	internal const uint SHGFI_ICON = 0x000000100;
	internal const uint SHGFI_SMALLICON = 0x000000001;
	internal const uint MF_STRING = 0x00000000;
	internal const uint MF_SEPARATOR = 0x00000800;
	internal const uint MIIM_BITMAP = 0x00000080;
	internal const uint TPM_LEFTALIGN = 0x0000;
	internal const uint TPM_BOTTOMALIGN = 0x0020;
	internal const uint TPM_RIGHTBUTTON = 0x0002;
	internal const uint TPM_NONOTIFY = 0x0080;
	internal const uint TPM_RETURNCMD = 0x0100;
	internal const int GCLP_HICON = -14;
	internal const int GCLP_HICONSM = -34;
	internal const int ICON_SMALL = 0;
	internal const int ICON_BIG = 1;
	internal const int ICON_SMALL2 = 2;

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
	/// </summary>
	internal const uint PROC_THREAD_ATTRIBUTE_DESKTOP_APP_POLICY = 0x00020012;
	internal const uint PROCESS_CREATION_DESKTOP_APP_BREAKAWAY_DISABLE_PROCESS_TREE = 0x02;
	internal const uint PROCESS_CREATION_DESKTOP_APP_BREAKAWAY_OVERRIDE = 0x04;

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate
	/// </summary>
	internal const uint ES_SYSTEM_REQUIRED = 0x00000001;
	internal const uint ES_DISPLAY_REQUIRED = 0x00000002;
	internal const uint ES_CONTINUOUS = 0x80000000;

	internal static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);
	internal static readonly IntPtr HWND_TOPMOST = new(-1);
	internal static readonly IntPtr HWND_NOTOPMOST = new(-2);
	internal static readonly IntPtr HBMMENU_POPUP_CLOSE = new(8);
	internal static readonly IntPtr HBMMENU_POPUP_RESTORE = new(9);

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptacquirecontextw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptAcquireContextW(
			out IntPtr hProv,
			string? pszContainer,
			string? pszProvider,
			uint dwProvType,
			uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptcreatehash
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptCreateHash(
		 IntPtr hProv,
		 uint Algid,
		 IntPtr hKey,
		 uint dwFlags,
		 out IntPtr phHash);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-crypthashdata
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptHashData(
		 IntPtr hHash,
		 ReadOnlySpan<byte> pbData,
		 uint dataLen,
		 uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptgethashparam
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptGetHashParam(
		 IntPtr hHash,
		 uint dwParam,
		 [Out] byte[]? pbData,
		 ref uint pdwDataLen,
		 uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptdestroyhash
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptDestroyHash(IntPtr hHash);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptreleasecontext
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptReleaseContext(IntPtr hProv, uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstvolumew
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr FindFirstVolumeW(
		[MarshalUsing(CountElementName = "cchBufferLength")][Out] char[] lpszVolumeName,
		uint cchBufferLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findnextvolumew
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool FindNextVolumeW(
		IntPtr hFindVolume,
		[MarshalUsing(CountElementName = "cchBufferLength")][Out] char[] lpszVolumeName,
		uint cchBufferLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findvolumeclose
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool FindVolumeClose(IntPtr hFindVolume);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-querydosdevicew
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint QueryDosDeviceW(
		string lpDeviceName,
		[MarshalUsing(CountElementName = "ucchMax")][Out] char[] lpTargetPath,
		int ucchMax);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamesforvolumenamew
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetVolumePathNamesForVolumeNameW(
		string lpszVolumeName,
		[MarshalUsing(CountElementName = "cchBufferLength")][Out] char[] lpszVolumeNamePaths,
		uint cchBufferLength,
		ref uint lpcchReturnLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumenameforvolumemountpointw
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetVolumeNameForVolumeMountPointW(
		string lpszVolumeMountPoint,
		[MarshalUsing(CountElementName = "cchBufferLength")][Out] char[] lpszVolumeName,
		uint cchBufferLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mssip/nf-mssip-cryptsipretrievesubjectguid
	/// </summary>
	[LibraryImport("crypt32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptSIPRetrieveSubjectGuid(
		string FileName,
		IntPtr hFileIn,
		out Guid pgActionID);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateFileW(
		string lpFileName,
		uint dwDesiredAccess,
		uint dwShareMode,
		IntPtr lpSecurityAttributes,
		uint dwCreationDisposition,
		uint dwFlagsAndAttributes,
		IntPtr hTemplateFile);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/handleapi/nf-handleapi-closehandle
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CloseHandle(IntPtr hObject);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwindowpos
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetWindowPos(
		IntPtr hWnd,
		IntPtr hWndInsertAfter,
		int X,
		int Y,
		int cx,
		int cy,
		uint uFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shell_notifyiconw
	/// </summary>
	[LibraryImport("shell32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setforegroundwindow
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetForegroundWindow(IntPtr hWnd);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-postmessagew
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool PostMessageW(
		IntPtr hWnd,
		WinMsg Msg,
		UIntPtr wParam,
		IntPtr lParam);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-createpopupmenu
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreatePopupMenu();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-appendmenuw
	/// </summary>
	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AppendMenuW(
		IntPtr hMenu,
		uint uFlags,
		UIntPtr uIDNewItem,
		string? lpNewItem);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-trackpopupmenuex
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint TrackPopupMenuEx(
		IntPtr hMenu,
		uint uFlags,
		int x,
		int y,
		IntPtr hWnd,
		IntPtr lptpm);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setmenuiteminfow
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetMenuItemInfoW(
		IntPtr hMenu,
		uint item,
		int fByPosition,
		ref MENUITEMINFOW lpmii);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-destroymenu
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DestroyMenu(IntPtr hMenu);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-destroyicon
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DestroyIcon(IntPtr hIcon);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getclasslongptrw
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetClassLongPtrW(IntPtr hWnd, int nIndex);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createbitmap
	/// </summary>
	[LibraryImport("gdi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateBitmap(
		int nWidth,
		int nHeight,
		uint cPlanes,
		uint cBitsPerPel,
		IntPtr lpvBits);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-createiconindirect
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateIconIndirect(ref ICONINFO piconinfo);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-deleteobject
	/// </summary>
	[LibraryImport("gdi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeleteObject(IntPtr ho);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-registerwindowmessagew
	/// </summary>
	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint RegisterWindowMessageW(string lpString);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shgetfileinfow
	/// </summary>
	[LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SHGetFileInfoW(
		string pszPath,
		uint dwFileAttributes,
		ref SHFILEINFOW psfi,
		uint cbFileInfo,
		uint uFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createfilemappinga
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateFileMappingW(
		IntPtr hFile,
		IntPtr pFileMappingAttributes,
		uint flProtect,
		uint dwMaximumSizeHigh,
		uint dwMaximumSizeLow,
		string? lpName);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfilesize
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetFileSize(IntPtr hFile, ref uint lpFileSizeHigh);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr MapViewOfFile(
		IntPtr hFileMappingObject,
		uint dwDesiredAccess,
		uint dwFileOffsetHigh,
		uint dwFileOffsetLow,
		IntPtr dwNumberOfBytesToMap);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dbghelp/nf-dbghelp-imagedirectoryentrytodataex
	/// </summary>
	[LibraryImport("DbgHelp.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr ImageDirectoryEntryToDataEx(
		IntPtr Base,
		int MappedAsImage,
		ushort DirectoryEntry,
		ref uint Size,
		ref IntPtr FoundHeader);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-unmapviewoffile
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int UnmapViewOfFile(IntPtr lpBaseAddress);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dbghelp/nf-dbghelp-imagentheader
	/// </summary>
	[LibraryImport("DbgHelp.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr ImageNtHeader(IntPtr ImageBase);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dbghelp/nf-dbghelp-imagervatova
	/// </summary>
	[LibraryImport("DbgHelp.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr ImageRvaToVa(
		IntPtr NtHeaders,
		IntPtr Base,
		uint Rva,
		IntPtr LastRvaSection);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation#system_codeintegrity_information
	/// </summary>
	[LibraryImport("NTDLL")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int NtQuerySystemInformation(
	int SystemInformationClass,
	IntPtr SystemInformation,
	int SystemInformationLength,
	ref int ReturnLength
	);


	/// <summary>
	/// https://learn.microsoft.com/he-il/windows/win32/api/winver/nf-winver-getfileversioninfosizeexw
	/// </summary>
	[LibraryImport("Version.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetFileVersionInfoSizeExW(uint dwFlags, string filename, out int handle);


	/// <summary>
	/// https://learn.microsoft.com/he-il/windows/win32/api/winver/nf-winver-verqueryvaluew
	/// If it returns 0, it just means the data isn't there.
	/// </summary>
	[LibraryImport("Version.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int VerQueryValueW(IntPtr block, string subBlock, out IntPtr buffer, out uint len);


	/// <summary>
	/// https://learn.microsoft.com/he-il/windows/win32/api/winver/nf-winver-getfileversioninfoexw
	/// </summary>
	[LibraryImport("Version.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetFileVersionInfoExW(uint dwFlags, string filename, int handle, int len, [Out] byte[] data);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptdecodeobject
	/// </summary>
	[LibraryImport("crypt32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptDecodeObject(
		uint dwCertEncodingType,        // Specifies the encoding type used in the encoded message
		IntPtr lpszStructType,          // Pointer to a null-terminated ANSI string that identifies the type of the structure to be decoded
		[In] byte[] pbEncoded,          // Pointer to a buffer that contains the encoded structure
		uint cbEncoded,                 // Size, in bytes, of the pbEncoded buffer
		uint dwFlags,                   // Flags that modify the behavior of the function
		IntPtr pvStructInto,            // Pointer to a buffer that receives the decoded structure
		ref uint pcbStructInfo          // Pointer to a variable that specifies the size, in bytes, of the pvStructInfo buffer
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-certgetnamestringw
	/// </summary>
	[LibraryImport("crypt32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CertGetNameStringW(
		IntPtr pCertContext, // The handle property of the certificate object
		int dwType,
		int dwFlags,
		IntPtr pvTypePara,
		[Out] char[] pszNameString,
		int cchNameString
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-openscmanagerw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr OpenSCManagerW(
		   string? lpMachineName,
		   string? lpDatabaseName,
		   uint dwDesiredAccess
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-openservicew
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr OpenServiceW(
		IntPtr hSCManager,
		string lpServiceName,
		uint dwDesiredAccess
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ChangeServiceConfigW(
		IntPtr hService,
		uint dwServiceType,
		uint dwStartType,
		uint dwErrorControl,
		string? lpBinaryPathName,
		string? lpLoadOrderGroup,
		IntPtr lpdwTagId,
		IntPtr lpDependencies,
		string? lpServiceStartName,
		string? lpPassword,
		string? lpDisplayName
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-closeservicehandle
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CloseServiceHandle(
		IntPtr hSCObject
	);


	/// <summary>
	/// https://learn.microsoft.com//windows/win32/api/winreg/nf-winreg-regnotifychangekeyvalue
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RegNotifyChangeKeyValue(
		SafeRegistryHandle hKey,
		[MarshalAs(UnmanagedType.Bool)] bool watchSubtree,
		RegNotifyFilter notifyFilter,
		IntPtr hEvent,
		[MarshalAs(UnmanagedType.Bool)] bool asynchronous);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptsignmessage
	/// </summary>
	[LibraryImport("crypt32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptSignMessage(
		IntPtr pSignPara,
		[MarshalAs(UnmanagedType.Bool)] bool fDetachedSignature,
		uint cToBeSigned,
		[In] IntPtr[] rgpbToBeSigned,
		[In] uint[] rgcbToBeSigned,
		IntPtr pbSignedBlob,
		ref uint pcbSignedBlob);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccrypto/signersignex3
	/// </summary>
	[LibraryImport("Mssign32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SignerSignEx3(
	uint dwFlags,
	IntPtr pSubjectInfo,
	IntPtr pSigningCert,
	IntPtr pSignatureInfo,
	IntPtr pProviderInfo,
	uint dwTimestampFlags,
	[MarshalAs(UnmanagedType.LPStr)] string? pszTimestampAlgorithmOid,
	string? pwszHttpTimeStamp,
	IntPtr psRequest,
	IntPtr pSipData,
	IntPtr ppSignerContext,
	IntPtr pCryptoPolicy,
	IntPtr pSignEx3Params,
	IntPtr ppReserved);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccrypto/signerfreesignercontext
	/// </summary>
	[LibraryImport("Mssign32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SignerFreeSignerContext(IntPtr pSignerContext);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptopenalgorithmprovider
	/// </summary>
	[LibraryImport("BCRYPT", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptOpenAlgorithmProvider(
	out IntPtr phAlgorithm, // Output parameter to receive the handle of the cryptographic algorithm.
	string pszAlgId, // The algorithm identifier (e.g., AES, SHA256, etc.).
	string? pszImplementation, // The implementation name (null for default).
	uint dwFlags); // Flags to control the function behavior.


	/// <summary>
	/// Releases the algorithm handle acquired by 'BCryptOpenAlgorithmProvider'.
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptclosealgorithmprovider
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptmsggetparam
	/// </summary>
	[LibraryImport("crypt32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptMsgGetParam(
		IntPtr hCryptMsg,
		int dwParamType,
		int dwIndex,
		[Out] byte[]? pvData, // pvData is populated by CryptMsgGetParam with data from the cryptographic message
		ref int pcbData
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatopen
	/// </summary>
	[LibraryImport("WinTrust.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CryptCATOpen(
		string FileName, // The name of the catalog file.
		uint OpenFlags, // Flags to control the function behavior.
		IntPtr MainCryptProviderHandle, // Handle to the cryptographic service provider.
		uint PublicVersion, // The public version number.
		uint EncodingType); // The encoding type.


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatenumeratemember
	/// </summary>
	[LibraryImport("WinTrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CryptCATEnumerateMember(
		IntPtr MeowLogHandle, // Handle to the catalog context.
		IntPtr PrevCatalogMember); // Pointer to the previous catalog member.


	/// <summary>
	/// Closes the catalog context.
	/// https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatclose
	/// </summary>
	[LibraryImport("WinTrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CryptCATClose(IntPtr MainCryptProviderHandle);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminacquirecontext2
	/// </summary>
	[LibraryImport("WinTrust.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptCATAdminAcquireContext2(
		ref IntPtr hCatAdmin, // the first parameter: a reference to a pointer to store the handle
		IntPtr pgSubsystem, // the second parameter: a pointer to a GUID that identifies the subsystem
		string pwszHashAlgorithm, // the third parameter: a string that specifies the hash algorithm to use
		IntPtr pStrongHashPolicy, // the fourth parameter: a pointer to a structure that specifies the strong hash policy
		uint dwFlags // the fifth parameter: a flag value that controls the behavior of the function
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminreleasecontext
	/// </summary>
	[LibraryImport("WinTrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptCATAdminReleaseContext(
		IntPtr hCatAdmin, // the first parameter: a pointer to the handle to release
		uint dwFlags // the second parameter: a flag value that controls the behavior of the function
	);


	/// <summary>
	/// Calculate the hash of a file.
	/// </summary>
	[LibraryImport("WinTrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CryptCATAdminCalcHashFromFileHandle3(
		IntPtr hCatAdmin, // the first parameter: a pointer to the handle of the catalog administrator context
		IntPtr hFile, // the second parameter: a pointer to the handle of the file to hash
		ref int pcbHash, // the third parameter: a reference to an integer that specifies the size of the hash buffer
		IntPtr pbHash, // the fourth parameter: a pointer to a buffer to store the hash value
		uint dwFlags // the fifth parameter: a flag value that controls the behavior of the function
	);


	/// <summary>
	/// Compute the hash of the first page of a file using a native function from Wintrust.dll
	/// </summary>
	[LibraryImport("Wintrust.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int ComputeFirstPageHash( // the method signature
		string pszAlgId, // the first parameter: the name of the hash algorithm to use
		string filename, // the second parameter: the name of the file to hash
		IntPtr buffer, // the third parameter: a pointer to a buffer to store the hash value
		int bufferSize // the fourth parameter: the size of the buffer in bytes
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wintrust/nf-wintrust-winverifytrust
	/// </summary>
	[LibraryImport("wintrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial WinVerifyTrustResult WinVerifyTrust(
		IntPtr hwnd,
		ref Guid pgActionID,
		IntPtr pWVTData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wintrust/nf-wintrust-wthelperprovdatafromstatedata
	/// </summary>
	[LibraryImport("wintrust.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);


	/// <summary>
	/// Queries the security policy for a specified provider and key, returning the value type and size.
	/// Initializes a UNICODE_STRING structure from a given string.
	/// </summary>
	[LibraryImport("Wldp.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WldpQuerySecurityPolicy(
	ref UNICODE_STRING Provider,
	ref UNICODE_STRING Key,
	ref UNICODE_STRING ValueName,
	out WLDP_SECURE_SETTING_VALUE_TYPE ValueType,
	IntPtr Value,
	ref uint ValueSize);


	internal static UNICODE_STRING InitUnicodeString(string s)
	{
		UNICODE_STRING us;
		us.Length = (ushort)(s.Length * 2);
		us.MaximumLength = (ushort)((s.Length * 2) + 2);
		us.Buffer = Marshal.StringToHGlobalUni(s);
		return us;
	}

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getwindowplacement
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetWindowPlacement(IntPtr hWnd, ref WINDOWPLACEMENT lpwndpl);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptgetproperty
	/// </summary>
	[LibraryImport("BCRYPT", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptGetProperty(
		IntPtr hObject,
		string pszProperty,
		IntPtr pbOutput,
		uint cbOutput,
		out uint pcbResult,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptcreatehash
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptCreateHash(
		IntPtr hAlgorithm,
		out IntPtr phHash,
		IntPtr pbHashObject,
		uint cbHashObject,
		IntPtr pbSecret,
		uint cbSecret,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcrypthashdata
	/// </summary>
	[LibraryImport("BCRYPT", EntryPoint = "BCryptHashData")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptHashData_Byte(
		IntPtr hHash,
		[In] byte[] pbInput,
		uint cbInput,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcrypthashdata
	/// </summary>
	[LibraryImport("BCRYPT", EntryPoint = "BCryptHashData")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptHashData_Ptr(
		IntPtr hHash,
		byte* pbInput,
		uint cbInput,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptfinishhash
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptFinishHash(
		IntPtr hHash,
		IntPtr pbOutput,
		uint cbOutput,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptdestroyhash
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptDestroyHash(IntPtr hHash);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwindowlongptrw
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SetWindowLongPtrW(IntPtr hWnd, int nIndex, nint newProc);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getwindowlongptrw
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetWindowLongPtrW(IntPtr hWnd, int nIndex);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dwmapi/nf-dwmapi-dwmsetwindowattribute
	/// </summary>
	[LibraryImport("dwmapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref uint pvAttribute, int cbAttribute);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getphysicallyinstalledsystemmemory
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetPhysicallyInstalledSystemMemory(out ulong totalMemoryKilobytes);


	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool K32GetProcessMemoryInfo(IntPtr hProcess, ref PROCESS_MEMORY_COUNTERS_EX2 counters, uint size);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocess
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetCurrentProcess();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getbestinterface
	/// </summary>
	/// <returns>Returns NO_ERROR (0) on success</returns>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getifentry
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetIfEntry(ref MIB_IFROW pIfRow);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getifentry2
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetIfEntry2(ref MIB_IF_ROW2 Row);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getiftable2ex
	/// The returned table has to be released with <see cref="FreeMibTable(IntPtr)"/>.
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetIfTable2Ex(MIB_IF_TABLE_LEVEL Level, out IntPtr Table);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-freemibtable
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void FreeMibTable(IntPtr Memory);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath
	/// </summary>
	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SHGetKnownFolderPath(
	ref Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/userenv/nf-userenv-refreshpolicyex
	/// </summary>
	[LibraryImport("userenv.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool RefreshPolicyEx([MarshalAs(UnmanagedType.Bool)] bool bMachine, uint dwOptions);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netusermodalsget
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUserModalsGet(
		string? servername,
		int level,
		out IntPtr bufptr
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netusermodalsset
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUserModalsSet(
		string? servername,
		int level,
		IntPtr bufptr,
		out uint parm_err
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/lmapibuf/nf-lmapibuf-netapibufferfree
	/// </summary>
	[LibraryImport("netapi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int NetApiBufferFree(IntPtr Buffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/lmapibuf/nf-lmapibuf-netapibufferallocate
	/// </summary>
	[LibraryImport("netapi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetApiBufferAllocate(
		uint ByteCount,
		out IntPtr Buffer
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaopenpolicy
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaOpenPolicy(
		ref LSA_UNICODE_STRING SystemName,
		ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
		int DesiredAccess,
		out IntPtr PolicyHandle
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaenumerateaccountswithuserright
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaEnumerateAccountsWithUserRight(
		IntPtr PolicyHandle,
		ref LSA_UNICODE_STRING UserRight,
		out IntPtr EnumerationBuffer,
		out int CountReturned
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaclose
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int LsaClose(IntPtr PolicyHandle);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsafreememory
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int LsaFreeMemory(IntPtr Buffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaqueryinformationpolicy
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaQueryInformationPolicy(
		IntPtr PolicyHandle,
		int InformationClass,
		out IntPtr Buffer
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratecategories
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditEnumerateCategories(
		out IntPtr ppAuditCategoriesArray,
		out uint pCountReturned
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratesubcategories
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditEnumerateSubCategories(
		IntPtr pAuditCategoryGuid,
		[MarshalAs(UnmanagedType.Bool)] bool bRetrieveAllSubCategories,
		out IntPtr ppAuditSubCategoriesArray,
		out uint pCountReturned
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditQuerySystemPolicy(
		IntPtr pSubCategoryGuids,
		uint PolicyCount,
		out IntPtr ppAuditPolicy
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditfree
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void AuditFree(IntPtr Buffer);


	[LibraryImport("samlib.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamConnect(
		ref LSA_UNICODE_STRING ServerName,
		out IntPtr ServerHandle,
		uint DesiredAccess,
		IntPtr ObjectAttributes
	);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamOpenDomain(
		IntPtr ServerHandle,
		uint DesiredAccess,
		IntPtr DomainId,
		out IntPtr DomainHandle
	);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamQueryInformationDomain(
		IntPtr DomainHandle,
		int DomainInformationClass,
		out IntPtr Buffer
	);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamCloseHandle(IntPtr SamHandle);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamFreeMemory(IntPtr Buffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netusergetinfo
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUserGetInfo(
		string? servername,
		string username,
		uint level,
		out IntPtr bufptr
	);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamOpenUser(
	IntPtr DomainHandle,
	uint DesiredAccess,
	uint UserId,
	out IntPtr UserHandle
	);


	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamQueryInformationUser(
		IntPtr UserHandle,
		int UserInformationClass,
		out IntPtr Buffer
	);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdOpenSystemStore(out IntPtr storeHandle);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdCloseStore(IntPtr storeHandle);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdOpenObject(IntPtr storeHandle, ref Guid identifier, out IntPtr objectHandle);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdCloseObject(IntPtr objectHandle);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdSetElementDataWithFlags(
		IntPtr objectHandle,
		uint elementType,
		uint flags,
		IntPtr data,
		uint dataSize);


	[LibraryImport("bcd.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BcdGetElementDataWithFlags(
		IntPtr objectHandle,
		uint elementType,
		uint flags,
		IntPtr data,
		ref uint dataSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-rtlntstatustodoserror
	/// </summary>
	[LibraryImport("NTDLL")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RtlNtStatusToDosError(int ntStatus);


	[LibraryImport("NTDLL", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RtlQueryImageMitigationPolicy(
	string? imagePath,
	IMAGE_MITIGATION_POLICY policy,
	uint Flags,
	IntPtr buffer,
	uint bufferSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/debug/rtlsetimagemitigationpolicy-function
	/// </summary>
	[LibraryImport("NTDLL", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RtlSetImageMitigationPolicy(
	  string? imagePath,
	  IMAGE_MITIGATION_POLICY policy,
	  uint Flags,
	  IntPtr buffer,
	  uint bufferSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CreateProcessW(
		string? lpApplicationName,
		string lpCommandLine,
		IntPtr lpProcessAttributes,
		IntPtr lpThreadAttributes,
		[MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
		uint dwCreationFlags,
		IntPtr lpEnvironment,
		string? lpCurrentDirectory,
		ref STARTUPINFO lpStartupInfo,
		out PROCESS_INFORMATION lpProcessInformation);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CreateProcessW(
		string? lpApplicationName,
		string lpCommandLine,
		IntPtr lpProcessAttributes,
		IntPtr lpThreadAttributes,
		[MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
		uint dwCreationFlags,
		IntPtr lpEnvironment,
		string? lpCurrentDirectory,
		ref STARTUPINFOEX lpStartupInfo,
		out PROCESS_INFORMATION lpProcessInformation);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool TerminateProcess(IntPtr hProcess, uint uExitCode);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw
	/// </summary>
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-getprocaddress
	/// Get the address of a procedure (function) from a loaded library
	/// Windows uses ANSI encoding for exported function names so we cannot use Unicode for GetProcAddress.
	/// Raw unmanaged signature using byte* to avoid any need for runtime string marshalling.
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	private static partial IntPtr GetProcAddress(IntPtr hModule, byte* lpProcName);

	/// <summary>
	/// Safe wrapper around GetProcAddress that takes a string and does necessary validation and conversion.
	/// </summary>
	internal static IntPtr GetProcAddress(IntPtr hModule, string procName)
	{
		if (hModule == IntPtr.Zero)
		{
			throw new ArgumentException("Module handle cannot be zero.", nameof(hModule));
		}

		ReadOnlySpan<char> nameSpan = procName.AsSpan();
		int len = nameSpan.Length;

		// Export names are strictly in the ASCII subset; validate and convert.
		// Stackalloc for typical short names to avoid allocation.
		Span<byte> buffer = len <= 64 ? stackalloc byte[len + 1] : new byte[len + 1];

		for (int i = 0; i < len; i++)
		{
			char c = nameSpan[i];
			if (c > 0x7F)
			{
				throw new ArgumentException("Export (procedure) names must be ASCII.", nameof(procName));
			}
			buffer[i] = (byte)c;
		}

		// Null-terminate
		buffer[len] = 0;

		unsafe
		{
			fixed (byte* pName = buffer)
			{
				IntPtr addr = GetProcAddress(hModule, pName);
				return addr;
			}
		}
	}


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/psapi/nf-psapi-getperformanceinfo
	/// </summary>
	[LibraryImport("psapi.dll", SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool GetPerformanceInfo(ref PerformanceInformation pPerformanceInformation, int size);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-couninitialize
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void CoUninitialize();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoCreateInstance(
		in Guid rclsid,
		IntPtr pUnkOuter,
		uint dwClsContext,
		in Guid riid,
		out IntPtr ppv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaaddaccountrights
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaAddAccountRights(
	IntPtr PolicyHandle,
	IntPtr AccountSid,
	ref LSA_UNICODE_STRING UserRights,
	uint CountOfRights
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsaremoveaccountrights
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaRemoveAccountRights(
		IntPtr PolicyHandle,
		IntPtr AccountSid,
		[MarshalAs(UnmanagedType.Bool)] bool AllRights,
		ref LSA_UNICODE_STRING UserRights,
		uint CountOfRights
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditsetsystempolicy
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditSetSystemPolicy(
	IntPtr pAuditPolicy,
	uint PolicyCount
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditlookupsubcategorynamew
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditLookupSubCategoryNameW(
		IntPtr pAuditSubCategoryGuid,
		out IntPtr ppszSubCategoryName
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditlookupcategorynamew
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AuditLookupCategoryNameW(
		IntPtr pAuditCategoryGuid,
		out IntPtr ppszCategoryName
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-lookupprivilegevaluew
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out LUID lpLuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AdjustTokenPrivileges(IntPtr TokenHandle, [MarshalAs(UnmanagedType.Bool)] bool DisableAllPrivileges,
		ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fdi/nf-fdi-fdicreate
	/// </summary>
	[LibraryImport("cabinet.dll")]
	[UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr FDICreate(IntPtr pfnalloc, IntPtr pfnfree, IntPtr pfnopen, IntPtr pfnread, IntPtr pfnwrite, IntPtr pfnclose, IntPtr pfnseek, int cpuType, IntPtr perf);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fdi/nf-fdi-fdidestroy
	/// </summary>
	[LibraryImport("cabinet.dll")]
	[UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool FDIDestroy(IntPtr hdfi);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/fdi/nf-fdi-fdicopy
	/// </summary>
	[LibraryImport("cabinet.dll", StringMarshalling = StringMarshalling.Utf16)]
	[UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool FDICopy(IntPtr hdfi, string pszCabinet, string pszCabPath, int flags, IntPtr fnNotify, IntPtr fnDecrypt, IntPtr userData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-startservicew
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool QueryServiceStatusEx(
		IntPtr hService,
		int InfoLevel,
		IntPtr lpBuffer,
		uint cbBufSize,
		out uint pcbBytesNeeded);


	// https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_status_process
	internal const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
	internal const uint SERVICE_ACCEPT_STOP = 0x00000001;
	internal const uint SERVICE_ACCEPT_SHUTDOWN = 0x00000004;

	// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-controlservice
	internal const uint SERVICE_CONTROL_STOP = 0x00000001;

	// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Services/constant.SERVICE_CONTROL_SHUTDOWN.html
	internal const uint SERVICE_CONTROL_SHUTDOWN = 0x00000005;


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-startservicectrldispatcherw
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool StartServiceCtrlDispatcherW([In] SERVICE_TABLE_ENTRY[] lpServiceStartTable);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-registerservicectrlhandlerexw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr RegisterServiceCtrlHandlerExW(string lpServiceName, IntPtr lpHandlerProc, IntPtr lpContext);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-setservicestatus
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS_PROCESS lpServiceStatus);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-registereventsourcew
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr RegisterEventSourceW(string? lpUNCServerName, string lpSourceName);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-deregistereventsource
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeregisterEventSource(IntPtr hEventLog);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-reporteventw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ReportEventW(
		IntPtr hEventLog,
		ushort wType,
		ushort wCategory,
		uint dwEventID,
		IntPtr lpUserSid,
		ushort wNumStrings,
		uint dwDataSize,
		IntPtr lpStrings,
		IntPtr lpRawData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regcreatekeyexw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RegCreateKeyExW(
		IntPtr hKey,
		string lpSubKey,
		uint Reserved,
		string? lpClass,
		uint dwOptions,
		uint samDesired,
		IntPtr lpSecurityAttributes,
		out IntPtr phkResult,
		out uint lpdwDisposition);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regsetvalueexw
	/// </summary>
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RegSetValueExW(
		IntPtr hKey,
		string lpValueName,
		uint Reserved,
		uint dwType,
		[In] byte[] lpData,
		uint cbData);


	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RegCloseKey(IntPtr hKey);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information
	/// </summary>
	internal const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;


	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/jobapi2/nf-jobapi2-setinformationjobobject
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetInformationJobObject(
		IntPtr hJob,
		JOBOBJECTINFOCLASS JobObjectInformationClass,
		ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInformation,
		uint cbJobObjectInformationLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-checktokenmembership
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CheckTokenMembership(IntPtr TokenHandle, IntPtr SidToCheck, [MarshalAs(UnmanagedType.Bool)] out bool IsMember);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptenumcontextfunctions
	/// </summary>
	[LibraryImport("BCRYPT", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptEnumContextFunctions(
	uint dwTable,
	string pszContext,
	uint dwInterface,
	ref uint pcFunctions,
	ref IntPtr ppBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptresolveproviders
	/// </summary>
	[LibraryImport("BCRYPT", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptResolveProviders(
		string pszContext,
		uint dwInterface,
		string? pszFunction,
		string? pszProvider,
		uint dwMode,
		uint dwFlags,
		ref uint pcbBuffer,
		ref IntPtr ppBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptfreebuffer
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void BCryptFreeBuffer(IntPtr pvBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptsetproperty
	/// </summary>
	[LibraryImport("BCRYPT", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptSetProperty(
		IntPtr hObject,
		string pszProperty,
		IntPtr pbInput,
		int cbInput,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccng/sslopenprovider
	/// </summary>
	[LibraryImport("ncrypt.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SslOpenProvider(
		ref ulong phSslProvider,
		IntPtr pszProviderName,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccng/sslenumciphersuites
	/// </summary>
	[LibraryImport("ncrypt.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SslEnumCipherSuites(
		ulong hSslProvider,
		ulong hPrivateKey,
		ref IntPtr ppCipherSuite,
		ref IntPtr ppEnumState,
		uint dwFlags);


	/// <summary>
	/// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Security/Cryptography/fn.SslEnumEccCurves.html
	/// </summary>
	[LibraryImport("ncrypt.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SslEnumEccCurves(
		ulong hSslProvider,
		ref uint pcCurves,
		ref IntPtr ppCurves,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccng/sslfreebuffer
	/// </summary>
	[LibraryImport("ncrypt.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SslFreeBuffer(IntPtr pvInput);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/seccng/sslfreeobject
	/// </summary>
	[LibraryImport("ncrypt.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SslFreeObject(
		ulong hObject,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptfindoidinfo
	/// </summary>
	[LibraryImport("crypt32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CryptFindOIDInfo(
		uint dwKeyType,
		IntPtr pvKey,
		uint dwGroupId);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptenumalgorithms
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptEnumAlgorithms(
		uint dwAlgOperations,
		out uint pAlgCount,
		out IntPtr ppAlgList,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptenumregisteredproviders
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptEnumRegisteredProviders(
		ref uint pcbBuffer,
		ref IntPtr ppBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratekeypair
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptGenerateKeyPair(
		IntPtr hAlgorithm,
		out IntPtr phKey,
		uint dwLength,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptdestroykey
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptDestroyKey(
		IntPtr hKey);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptfinalizekeypair
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptFinalizeKeyPair(
	IntPtr hKey,
	uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptgetfipsalgorithmmode
	/// </summary>
	[LibraryImport("BCRYPT")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BCryptGetFipsAlgorithmMode(out byte pfEnabled);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/disminitialize-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismInitialize(
		DISM.DismLogLevel LogLevel,
		string? LogFilePath,
		string? ScratchDirectory);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismopensession-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismOpenSession(
		string ImagePath,
		string? WindowsDirectory,
		string? SystemDrive,
		out IntPtr Session);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismgetcapabilities
	/// </summary>
	[LibraryImport("DismApi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismGetCapabilities(
	IntPtr Session,
	out IntPtr Capability,
	out uint Count);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismgetfeatures-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismGetFeatures(
		IntPtr Session,
		string? PackageName,
		DISM.DismPackageIdentifier PackageIdentifier,
		out IntPtr FeatureList,
		out uint FeatureCount);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismgetfeatureinfo-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismGetFeatureInfo(
		IntPtr Session,
		string FeatureName,
		string? Identifier,
		DISM.DismPackageIdentifier PackageIdentifier,
		out IntPtr FeatureInfo);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismenablefeature-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismEnableFeature(
		IntPtr Session,
		string FeatureName,
		string? Identifier,
		DISM.DismPackageIdentifier PackageIdentifier,
		[MarshalAs(UnmanagedType.Bool)] bool LimitAccess,
		IntPtr SourcePaths,
		uint SourcePathCount,
		[MarshalAs(UnmanagedType.Bool)] bool EnableAll,
		IntPtr CancelEvent,
		nint ProgressCallback,
		IntPtr UserData);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismdisablefeature-function
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismDisableFeature(
		IntPtr Session,
		string FeatureName,
		string? PackageName,
		[MarshalAs(UnmanagedType.Bool)] bool RemovePayload,
		IntPtr CancelEvent,
		nint ProgressCallback,
		IntPtr UserData);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismdelete-function
	/// </summary>
	[LibraryImport("DismApi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismDelete(IntPtr ptr);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismclosesession-function
	/// </summary>
	[LibraryImport("DismApi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismCloseSession(IntPtr Session);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismshutdown-function
	/// </summary>
	[LibraryImport("DismApi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismShutdown();


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismremovecapability
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismRemoveCapability(
	IntPtr Session,
	string Name,
	IntPtr CancelEvent,
	nint ProgressCallback,
	IntPtr UserData
	);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismaddcapability
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismAddCapability(
		IntPtr Session,
		string Name,
		[MarshalAs(UnmanagedType.Bool)] bool LimitAccess,
		IntPtr SourcePaths, // PCWSTR* (pointer to array of strings)
		uint SourcePathCount,
		IntPtr CancelEvent,
		nint ProgressCallback,
		IntPtr UserData
	);


	/// <summary>
	/// https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism/dismgetcapabilityinfo
	/// </summary>
	[LibraryImport("DismApi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DismGetCapabilityInfo(
		IntPtr Session,
		string CapabilityName,
		out IntPtr CapabilityInfo);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powerenumerate
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerEnumerate(
	IntPtr RootPowerKey,
	IntPtr SchemeGuid,
	IntPtr SubGroupOfPowerSettingsGuid,
	uint AccessFlags,
	uint Index,
	IntPtr Buffer,
	ref uint BufferSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powerreadfriendlyname
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerReadFriendlyName(
		IntPtr RootPowerKey,
		ref Guid SchemeGuid,
		IntPtr SubGroupOfPowerSettingsGuid,
		IntPtr PowerSettingGuid,
		IntPtr Buffer,
		ref uint BufferSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powerduplicatescheme
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerDuplicateScheme(
		IntPtr RootPowerKey,
		ref Guid SourceSchemeGuid,
		out IntPtr DestinationSchemeGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powersetting/nf-powersetting-powersetactivescheme
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerSetActiveScheme(
		IntPtr RootPowerKey,
		ref Guid SchemeGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powersetting/nf-powersetting-powergetactivescheme
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerGetActiveScheme(
		IntPtr UserRootPowerKey,
		out IntPtr ActivePolicyGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powergetuserconfiguredacpowermode
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerGetUserConfiguredACPowerMode(out Guid PowerModeGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powergetuserconfigureddcpowermode
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerGetUserConfiguredDCPowerMode(out Guid PowerModeGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-powerdeletescheme
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PowerDeleteScheme(
		IntPtr RootPowerKey,
		ref Guid SchemeGuid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-localfree
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr LocalFree(IntPtr hMem);


	/// <summary>
	/// https://learn.microsoft.com/windows/console/attachconsole
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int AttachConsole(int dwProcessId);


	/// <summary>
	/// https://learn.microsoft.com/windows/console/allocconsole
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int AllocConsole();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-lsantstatustowinerror
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaNtStatusToWinError(uint Status);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-lsad/6b3291a2-1265-498e-8e9d-f7e28962255e
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaQuerySecurityObject(
		IntPtr ObjectHandle,
		uint SecurityInformation,
		out IntPtr SecurityDescriptor
	);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-lsad/d4eb7286-5f19-4040-a0c1-d29136e0e58e
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint LsaSetSecurityObject(
		IntPtr ObjectHandle,
		uint SecurityInformation,
		IntPtr SecurityDescriptor
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptorlength
	/// </summary>
	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetSecurityDescriptorLength(IntPtr pSecurityDescriptor);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-createwellknownsid
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CreateWellKnownSid(
		int WellKnownSidType,
		IntPtr DomainSid,
		[Out] byte[] pSid,
		ref uint cbSid
	);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/538222f7-1b89-4811-949a-0eac62e38dce
	/// </summary>
	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamSetInformationUser(
		IntPtr UserHandle,
		int UserInformationClass,
		IntPtr Buffer
	);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/5d6a2817-caa9-41ca-a269-fd13ecbb4fa8
	/// </summary>
	[LibraryImport("samlib.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SamSetInformationDomain(
		IntPtr DomainHandle,
		int DomainInformationClass,
		IntPtr Buffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetLogicalProcessorInformationEx(
		LOGICAL_PROCESSOR_RELATIONSHIP RelationshipType,
		IntPtr Buffer,
		ref int ReturnedLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhopenqueryw
	/// </summary>
	[LibraryImport("PDH", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhOpenQueryW(
		string? szDataSource,
		nuint dwUserData,
		out IntPtr phQuery);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhaddenglishcounterw
	/// </summary>
	[LibraryImport("PDH", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhAddEnglishCounterW(
		IntPtr hQuery,
		string szFullCounterPath,
		nuint dwUserData,
		out IntPtr phCounter);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhcollectquerydata
	/// </summary>
	[LibraryImport("PDH")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhCollectQueryData(IntPtr hQuery);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhremovecounter
	/// </summary>
	[LibraryImport("PDH")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhRemoveCounter(IntPtr hCounter);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhclosequery
	/// </summary>
	[LibraryImport("PDH")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhCloseQuery(IntPtr hQuery);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhgetformattedcounterarrayw
	/// </summary>
	[LibraryImport("PDH")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhGetFormattedCounterArrayW(
		IntPtr hCounter,
		uint dwFormat,
		ref uint lpdwBufferSize,
		ref uint lpdwItemCount,
		IntPtr ItemBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetSystemFirmwareTable(
		uint FirmwareTableProviderSignature,
		uint FirmwareTableID,
		IntPtr pFirmwareTableBuffer,
		uint BufferSize
		);


	[LibraryImport("mdmlocalmanagement.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint RegisterDeviceWithLocalManagement(out uint alreadyRegistered);


	[LibraryImport("mdmlocalmanagement.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint ApplyLocalManagementSyncML(string syncMLRequest, out IntPtr syncMLResult);


	[LibraryImport("mdmlocalmanagement.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint UnregisterDeviceWithLocalManagement();


	[LibraryImport("NTDLL")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int NtEnumerateSystemEnvironmentValuesEx(uint InformationClass, IntPtr Buffer, ref uint BufferLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfirmwareenvironmentvariableexw
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetFirmwareEnvironmentVariableExW(string lpName, string lpGuid, IntPtr pBuffer, uint nSize, out uint pdwAttrib);

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setfirmwareenvironmentvariableexw
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetFirmwareEnvironmentVariableExW(string lpName, string lpGuid, IntPtr pValue, uint nSize, uint dwAttributes);

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-exitwindowsex
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ExitWindowsEx(uint uFlags, uint dwReason);

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powrprof/nf-powrprof-setsuspendstate
	/// </summary>
	[LibraryImport("powrprof.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetSuspendState(
		[MarshalAs(UnmanagedType.Bool)] bool Hibernate,
		[MarshalAs(UnmanagedType.Bool)] bool ForceCritical,
		[MarshalAs(UnmanagedType.Bool)] bool DisableWakeEvent);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-setcomputernameexw
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetComputerNameExW(
		COMPUTER_NAME_FORMAT NameType,
		string lpBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeviceIoControl(
		IntPtr hDevice,
		uint dwIoControlCode,
		void* lpInBuffer,
		uint nInBufferSize,
		void* lpOutBuffer,
		uint nOutBufferSize,
		ref uint lpBytesReturned,
		IntPtr lpOverlapped);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slopen
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll")]
	internal static partial int SLOpen(ref IntPtr phSLC);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slclose
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll")]
	internal static partial int SLClose(IntPtr hSLC);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetslidlist
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll")]
	internal static partial int SLGetSLIDList(
		IntPtr hSLC,
		int eQueryId,
		in Guid pQueryId,
		int eReturnId,
		ref uint pnReturnIds,
		ref IntPtr ppReturnIds);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetproductskuinformation
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial int SLGetProductSkuInformation(
		IntPtr hSLC,
		in Guid pSkuId,
		string pwszValueName,
		ref uint peDataType,
		ref uint pcbValue,
		ref IntPtr ppbValue);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetpkeyinformation
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial int SLGetPKeyInformation(
		IntPtr hSLC,
		in Guid pPKeyId,
		string pwszValueName,
		ref uint peDataType,
		ref uint pcbValue,
		ref IntPtr ppbValue);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetlicensingstatusinformation
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("sppc.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial int SLGetLicensingStatusInformation(
		IntPtr hSLC,
		in Guid pAppId,
		in Guid pSkuId,
		string? pwszRightName,
		ref uint pnStatusCount,
		ref IntPtr ppStatus);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetwindowsinformation
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("slc.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial int SLGetWindowsInformation(
		string pwszValueName,
		ref uint peDataType,
		ref uint pcbValue,
		ref IntPtr ppbValue);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/slpublic/nf-slpublic-slgetwindowsinformationdword
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("slc.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial int SLGetWindowsInformationDWORD(
		string pwszValueName,
		ref int pdwValue);


	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("slc.dll")]
	internal static partial int SLIsWindowsGenuineLocal(ref int pdwGenuineState);


	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("Clipc.dll")]
	internal static partial int ClipGetSubscriptionStatus(ref IntPtr ppSubscriptionStatus);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-clsidfromprogid
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("OLE32")]
	internal static partial int CLSIDFromProgID([MarshalAs(UnmanagedType.LPWStr)] string lpszProgID, out Guid lpclsid);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("OLE32", EntryPoint = "CoCreateInstance")]
	internal static partial int CoCreateInstanceForLicensing(in Guid rclsid, IntPtr pUnkOuter, uint dwClsContext, in Guid riid, out IEditionUpgradeManager ppv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-shcreatestreamonfileex
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("shlwapi.dll")]
	internal static partial int SHCreateStreamOnFileEx(
		ushort* pszFile,
		uint grfMode,
		uint dwAttributes,
		int fCreate,
		IntPtr pstmTemplate,
		void* ppstm);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cotaskmemfree
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("OLE32")]
	internal static partial void CoTaskMemFree(IntPtr pv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysallocstringlen
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SysAllocStringLen(char* source, uint length);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysfreestring
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("oleaut32.dll")]
	internal static partial void SysFreeString(IntPtr bstrStr);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysstringlen
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SysStringLen(IntPtr value);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-safearraygetlbound
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SafeArrayGetLBound(IntPtr safeArray, uint dimension, int* lowerBound);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-safearraygetubound
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SafeArrayGetUBound(IntPtr safeArray, uint dimension, int* upperBound);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-safearrayaccessdata
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SafeArrayAccessData(IntPtr safeArray, IntPtr* data);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-safearrayunaccessdata
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SafeArrayUnaccessData(IntPtr safeArray);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-safearraydestroy
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SafeArrayDestroy(IntPtr safeArray);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool InitializeProcThreadAttributeList(
		IntPtr lpAttributeList,
		uint dwAttributeCount,
		uint dwFlags,
		ref IntPtr lpSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool UpdateProcThreadAttribute(
		IntPtr lpAttributeList,
		uint dwFlags,
		IntPtr Attribute,
		IntPtr lpValue,
		IntPtr cbSize,
		IntPtr lpPreviousValue,
		IntPtr lpReturnSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-deleteprocthreadattributelist
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void DeleteProcThreadAttributeList(IntPtr lpAttributeList);


	/// <summary>
	/// Export restores any custom rule created in the Advanced Firewall settings of Windows Defender.
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial uint FWExportPolicy(
		string? wszMachineOrGPO,
		[MarshalAs(UnmanagedType.Bool)] bool fGPO,
		string wszFilePath,
		[MarshalAs(UnmanagedType.Bool)] out bool fSomeInfoLost);


	/// <summary>
	/// Importing overwrites everything in the Advanced Firewall settings of Windows Defender.
	/// It does not touch or overwrite the Firewall rules defined in the Group Policy.
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial uint FWImportPolicy(
		string? wszMachineOrGPO,
		[MarshalAs(UnmanagedType.Bool)] bool fGPO,
		string wszFilePath,
		[MarshalAs(UnmanagedType.Bool)] out bool fSomeInfoLost);


	/// <summary>
	/// Overwrites everything in the Advanced Firewall settings of Windows Defender with the default rules.
	/// It does not touch or overwrite the Firewall rules defined in the Group Policy.
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial uint FWRestoreDefaults(string? wszMachineOrGPO);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-fasp/230d1ae7-b42e-4d9c-b997-b1463aaa0ded
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll", StringMarshalling = StringMarshalling.Utf16)]
	internal static partial uint FWOpenPolicyStore(
		ushort wBinaryVersion,
		string? wszMachineOrGPO,
		FW_STORE_TYPE StoreType,
		FW_POLICY_ACCESS_RIGHT AccessRight,
		FW_POLICY_STORE_FLAGS dwFlags,
		out nint phPolicy);


	/// <summary>
	/// https://learn.microsoft.com/openspecs/windows_protocols/ms-fasp/2959ec3a-df7c-4da9-b118-385b62312067
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll")]
	internal static partial uint FWClosePolicyStore(nint hPolicy);


	/// <summary>
	/// It only deletes everything in the Advanced Firewall settings of Windows Defender.
	/// It does not delete any Firewall rules defined in the Group Policy.
	/// Deletion is instant.
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("FirewallAPI.dll")]
	internal static partial uint FWDeleteAllFirewallRules(nint hPolicy);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	internal static partial int EnumServicesStatusExW(
		IntPtr hSCManager, int infoLevel, uint dwServiceType, uint dwServiceState,
		IntPtr lpServices, uint cbBufSize, out uint pcbBytesNeeded, out uint lpServicesReturned,
		ref uint lpResumeHandle, string? pszGroupName);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryserviceconfigw
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("ADVAPI32", SetLastError = true)]
	internal static partial int QueryServiceConfigW(IntPtr hService, IntPtr lpServiceConfig, uint cbBufSize, out uint pcbBytesNeeded);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2w
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("ADVAPI32", SetLastError = true)]
	internal static partial int QueryServiceConfig2W(IntPtr hService, uint dwInfoLevel, IntPtr lpBuffer, uint cbBufSize, out uint pcbBytesNeeded);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-expandenvironmentstringsw
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	internal static partial uint ExpandEnvironmentStringsW(string lpSrc, IntPtr lpDst, uint nSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winver/nf-winver-getfileversioninfosizew
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("Version.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	internal static partial uint GetFileVersionInfoSizeW(string lptstrFilename, out uint dwHandle);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winver/nf-winver-getfileversioninfow
	/// </summary>
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[LibraryImport("Version.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	internal static partial int GetFileVersionInfoW(string lptstrFilename, uint dwHandle, uint dwLen, IntPtr lpData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/aclui/nf-aclui-editsecurity
	/// </summary>
	[LibraryImport("aclui.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool EditSecurity(IntPtr hwndOwner, ISecurityInformation psi);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-localalloc
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr LocalAlloc(uint uFlags, nuint uBytes);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryserviceobjectsecurity
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool QueryServiceObjectSecurity(
		IntPtr hService,
		uint dwSecurityInformation,
		IntPtr lpSecurityDescriptor,
		uint cbBufSize,
		out uint pcbBytesNeeded);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-setserviceobjectsecurity
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetServiceObjectSecurity(
		IntPtr hService,
		uint dwSecurityInformation,
		IntPtr lpSecurityDescriptor);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/aclui/nf-aclui-editsecurityadvanced
	/// </summary>
	[LibraryImport("aclui.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int EditSecurityAdvanced(IntPtr hwndOwner, ISecurityInformation psi, uint uSIPage);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-geteffectiverightsfromaclw
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetEffectiveRightsFromAclW(IntPtr pacl, ref TRUSTEE_W pTrustee, out uint pAccessRights);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptordacl
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetSecurityDescriptorDacl(IntPtr pSecurityDescriptor, out int lpbDaclPresent, out IntPtr pDacl, out int lpbDaclDefaulted);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shobjectproperties
	/// </summary>
	[LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SHObjectProperties(IntPtr hwnd, uint shopObjectType, string pszObjectName, string pszPropertyPage);


	// Service Access Rights and Control Constants
	internal const uint SERVICE_CHANGE_CONFIG = 0x0002;
	internal const uint SERVICE_START = 0x0010;
	internal const uint SERVICE_STOP = 0x0020;
	internal const uint SERVICE_PAUSE_CONTINUE = 0x0040;
	internal const uint SERVICE_QUERY_STATUS = 0x0004;

	// https://learn.microsoft.com/windows/win32/services/service-security-and-access-rights
	internal const uint SC_MANAGER_CONNECT = 0x0001;

	// https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_status_process
	internal const uint SERVICE_STOPPED = 0x00000001;
	internal const uint SERVICE_STOP_PENDING = 0x00000003;
	internal const uint SERVICE_RUNNING = 0x00000004;

	// https://learn.microsoft.com/openspecs/windows_protocols/ms-scmr/a7de3a4b-0b9e-4b9b-8863-b3dbc9bbe02b
	// Info level for QueryServiceStatusEx
	internal const int SC_STATUS_PROCESS_INFO = 0;

	// "https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299-"
	internal const int ERROR_SERVICE_ALREADY_RUNNING = 1056;

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw
	/// </summary>
	internal const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;

	internal const uint SERVICE_CONTROL_PAUSE = 0x00000002;
	internal const uint SERVICE_CONTROL_CONTINUE = 0x00000003;


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-controlservice
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ControlService(IntPtr hService, uint dwControl, ref SERVICE_STATUS lpServiceStatus);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ChangeServiceConfig2W(IntPtr hService, uint dwInfoLevel, IntPtr lpInfo);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-deleteservice
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeleteService(IntPtr hService);

	// Access right for deleting a service
	internal const uint DELETE = 0x00010000;


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-variantclear
	/// </summary>
	[LibraryImport("oleaut32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int VariantClear(ref VARIANT pvarg);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance
	/// </summary>
	[LibraryImport("OLE32", EntryPoint = "CoCreateInstance")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoCreateInstanceWbemLocator(
		in Guid rclsid,
		IntPtr pUnkOuter,
		uint dwClsContext,
		in Guid riid,
		out IWbemLocator ppv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance
	/// </summary>
	[LibraryImport("OLE32", EntryPoint = "CoCreateInstance")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoCreateInstanceWbemContext(
		in Guid rclsid,
		IntPtr pUnkOuter,
		uint dwClsContext,
		in Guid riid,
		out IWbemContext ppv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-cosetproxyblanket
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoSetProxyBlanket(
		IWbemServices pProxy,
		uint dwAuthnSvc,
		uint dwAuthzSvc,
		IntPtr pServerPrincName,
		uint dwAuthnLevel,
		uint dwImpLevel,
		IntPtr pAuthInfo,
		uint dwCapabilities);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable
	/// </summary>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder, int ulAf, int TableClass, uint Reserved);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable
	/// </summary>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder, int ulAf, int TableClass, uint Reserved);


	internal const int AF_INET = 2;
	internal const int AF_INET6 = 23;
	internal const int TCP_TABLE_OWNER_PID_ALL = 5;
	internal const int UDP_TABLE_OWNER_PID = 1;
	internal const uint MIB_TCP_STATE_LISTEN = 2;


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/commctrl/nf-commctrl-setwindowsubclass
	/// </summary>
	[LibraryImport("Comctl32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetWindowSubclass(IntPtr hWnd, IntPtr pfnSubclass, uint uIdSubclass, IntPtr dwRefData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/commctrl/nf-commctrl-defsubclassproc
	/// </summary>
	[LibraryImport("Comctl32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr DefSubclassProc(IntPtr hWnd, WinMsg uMsg, UIntPtr wParam, IntPtr lParam);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-findwindowexw
	/// </summary>
	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr FindWindowExW(IntPtr hWndParent, IntPtr hWndChildAfter, string lpszClass, string? lpszWindow);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-sendmessagew
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SendMessageW(IntPtr hWnd, WinMsg wMsg, int wParam, IntPtr lParam);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/commctrl/nf-commctrl-removewindowsubclass
	/// </summary>
	[LibraryImport("Comctl32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool RemoveWindowSubclass(IntPtr hWnd, IntPtr pfnSubclass, uint uIdSubclass);


	#region Windows App Package Management

	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw
	/// </summary>
	private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

	internal const int AsyncStatusCompleted = 1;

	internal const int AsyncStatusCanceled = 2;

	internal const int AsyncStatusError = 3;

	private static readonly Guid IAsyncInfoGuid = new("00000036-0000-0000-C000-000000000046");

	private static IntPtr AppxDeploymentClientModule { get; set; }

	/// <summary>
	/// Creates a new package deployment operation result captured from the raw WinRT ABI.
	/// </summary>
	/// <param name="status">The WinRT AsyncStatus value.</param>
	/// <param name="errorCode">The IAsyncInfo error code.</param>
	/// <param name="extendedErrorCode">The DeploymentResult extended error code.</param>
	/// <param name="errorText">The DeploymentResult error text.</param>
	/// <param name="activityId">The DeploymentResult activity ID.</param>
	internal readonly struct PackageDeploymentOperationResult(int status, int errorCode, int extendedErrorCode, string errorText, Guid activityId)
	{
		internal int Status => status;
		internal int ErrorCode => errorCode;
		internal int ExtendedErrorCode => extendedErrorCode;
		internal string ErrorText => errorText;
		internal Guid ActivityId => activityId;
	}

	/// <summary>
	/// Calls the native MSIX package reset deployment export from appxdeploymentclient.dll.
	/// </summary>
	/// <param name="packageFullName">The package full name to reset for the current user.</param>
	/// <param name="deploymentOperation">The returned IAsyncOperationWithProgress ABI pointer.</param>
	/// <returns>HRESULT returned by the native deployment API.</returns>
	internal static int MsixResetPackageAsync(string packageFullName, out IntPtr deploymentOperation) => MsixPackageMaintenanceAsync("MsixResetPackageAsync", packageFullName, out deploymentOperation);

	/// <summary>
	/// Calls the native MSIX package repair deployment export from appxdeploymentclient.dll.
	/// </summary>
	/// <param name="packageFullName">The package full name to repair for the current user.</param>
	/// <param name="deploymentOperation">The returned IAsyncOperationWithProgress ABI pointer.</param>
	/// <returns>HRESULT returned by the native deployment API.</returns>
	internal static int MsixRepairPackageAsync(string packageFullName, out IntPtr deploymentOperation) => MsixPackageMaintenanceAsync("MsixRepairPackageAsync", packageFullName, out deploymentOperation);

	/// <summary>
	/// Waits for a native MSIX package deployment operation.
	/// </summary>
	/// <param name="deploymentOperation">The IAsyncOperationWithProgress ABI pointer returned by the MSIX package deployment export.</param>
	/// <returns>The completed package deployment operation result.</returns>
	internal static PackageDeploymentOperationResult WaitForPackageDeploymentOperation(IntPtr deploymentOperation)
	{
		if (deploymentOperation == IntPtr.Zero)
		{
			throw new ArgumentException("Deployment operation cannot be zero.", nameof(deploymentOperation));
		}

		IntPtr asyncInfo = IntPtr.Zero;

		try
		{
			Marshal.ThrowExceptionForHR(QueryInterface(deploymentOperation, IAsyncInfoGuid, out asyncInfo));

			int status;
			do
			{
				Marshal.ThrowExceptionForHR(GetAsyncInfoStatus(asyncInfo, out status));
				if (status is 0)
				{
					Thread.Sleep(50);
				}
			}
			while (status is 0);

			int errorCode = 0;
			if (status is AsyncStatusError)
			{
				Marshal.ThrowExceptionForHR(GetAsyncInfoErrorCode(asyncInfo, out errorCode));
			}

			IntPtr deploymentResult = IntPtr.Zero;
			try
			{
				int getResultsHResult = GetPackageDeploymentResults(deploymentOperation, out deploymentResult);
				if (getResultsHResult < 0)
				{
					if (status is AsyncStatusCompleted)
					{
						Marshal.ThrowExceptionForHR(getResultsHResult);
					}

					return new PackageDeploymentOperationResult(status, errorCode, 0, string.Empty, Guid.Empty);
				}

				string errorText = string.Empty;
				Guid activityId = Guid.Empty;
				int extendedErrorCode = 0;

				if (deploymentResult != IntPtr.Zero)
				{
					errorText = GetDeploymentResultErrorText(deploymentResult);
					Marshal.ThrowExceptionForHR(GetDeploymentResultActivityId(deploymentResult, out activityId));
					Marshal.ThrowExceptionForHR(GetDeploymentResultExtendedErrorCode(deploymentResult, out extendedErrorCode));
				}

				return new PackageDeploymentOperationResult(status, errorCode, extendedErrorCode, errorText, activityId);
			}
			finally
			{
				ReleaseComObject(deploymentResult);
			}
		}
		finally
		{
			if (asyncInfo != IntPtr.Zero)
			{
				_ = CloseAsyncInfo(asyncInfo);
				ReleaseComObject(asyncInfo);
			}
		}
	}

	/// <summary>
	/// Releases a COM interface pointer.
	/// </summary>
	/// <param name="comObject">The COM interface pointer to release.</param>
	internal static void ReleaseComObject(IntPtr comObject)
	{
		if (comObject == IntPtr.Zero)
		{
			return;
		}

		unsafe
		{
			_ = ((delegate* unmanaged[Stdcall]<IntPtr, uint>)(*(*(void***)comObject + 2)))(comObject);
		}
	}

	/// <summary>
	/// Invokes a native MSIX package maintenance export that has the PackageManagement_*Async2 ABI shape.
	/// </summary>
	/// <param name="exportName">The appxdeploymentclient.dll export name.</param>
	/// <param name="packageFullName">The target package full name.</param>
	/// <param name="deploymentOperation">The returned IAsyncOperationWithProgress ABI pointer.</param>
	/// <returns>HRESULT returned by the native deployment API.</returns>
	private static int MsixPackageMaintenanceAsync(string exportName, string packageFullName, out IntPtr deploymentOperation)
	{
		IntPtr functionAddress = GetAppxDeploymentClientExport(exportName);
		deploymentOperation = IntPtr.Zero;

		unsafe
		{
			delegate* unmanaged[Stdcall]<char*, IntPtr*, int> packageMaintenanceAsync = (delegate* unmanaged[Stdcall]<char*, IntPtr*, int>)functionAddress;

			fixed (char* packageFullNamePointer = packageFullName)
			{
				IntPtr nativeDeploymentOperation = IntPtr.Zero;
				int hResult = packageMaintenanceAsync(packageFullNamePointer, &nativeDeploymentOperation);
				deploymentOperation = nativeDeploymentOperation;
				return hResult;
			}
		}
	}

	/// <summary>
	/// Gets an appxdeploymentclient.dll export by name from System32.
	/// </summary>
	/// <param name="exportName">The export name to resolve.</param>
	/// <returns>The export address.</returns>
	private static IntPtr GetAppxDeploymentClientExport(string exportName)
	{
		IntPtr module = AppxDeploymentClientModule;
		if (module == IntPtr.Zero)
		{
			module = LoadLibraryExW("appxdeploymentclient.dll", IntPtr.Zero, LOAD_LIBRARY_SEARCH_SYSTEM32);
			if (module == IntPtr.Zero)
			{
				throw new DllNotFoundException("Could not load appxdeploymentclient.dll from System32.");
			}

			AppxDeploymentClientModule = module;
		}

		IntPtr functionAddress = GetProcAddress(module, exportName);
		if (functionAddress == IntPtr.Zero)
		{
			throw new EntryPointNotFoundException($"{exportName} was not found in appxdeploymentclient.dll.");
		}

		return functionAddress;
	}


	/// <summary>
	/// Gets the raw buffer for an HSTRING.
	/// </summary>
	/// <param name="sourceString">The source HSTRING.</param>
	/// <param name="length">The number of UTF-16 code units in the returned buffer.</param>
	/// <returns>The raw UTF-16 buffer.</returns>
	[LibraryImport("combase.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial char* WindowsGetStringRawBuffer(IntPtr sourceString, out uint length);


	/// <summary>
	/// Deletes an HSTRING.
	/// </summary>
	/// <param name="sourceString">The HSTRING to delete.</param>
	/// <returns>HRESULT returned by WindowsDeleteString.</returns>
	[LibraryImport("combase.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WindowsDeleteString(IntPtr sourceString);


	private static int QueryInterface(IntPtr comObject, Guid iid, out IntPtr result)
	{
		result = IntPtr.Zero;

		unsafe
		{
			Guid requestedInterfaceId = iid;
			void* queriedInterface = null;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, void**, int>)(*(*(void***)comObject + 0)))(comObject, &requestedInterfaceId, &queriedInterface);
			result = (IntPtr)queriedInterface;
			return hResult;
		}
	}

	private static int GetAsyncInfoStatus(IntPtr asyncInfo, out int status)
	{
		status = 0;

		unsafe
		{
			int asyncStatus = 0;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)(*(*(void***)asyncInfo + 7)))(asyncInfo, &asyncStatus);
			status = asyncStatus;
			return hResult;
		}
	}

	private static int GetAsyncInfoErrorCode(IntPtr asyncInfo, out int errorCode)
	{
		errorCode = 0;

		unsafe
		{
			int asyncErrorCode = 0;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)(*(*(void***)asyncInfo + 8)))(asyncInfo, &asyncErrorCode);
			errorCode = asyncErrorCode;
			return hResult;
		}
	}

	private static int CloseAsyncInfo(IntPtr asyncInfo) => ((delegate* unmanaged[Stdcall]<IntPtr, int>)(*(*(void***)asyncInfo + 10)))(asyncInfo);

	private static int GetPackageDeploymentResults(IntPtr deploymentOperation, out IntPtr deploymentResult)
	{
		deploymentResult = IntPtr.Zero;

		unsafe
		{
			IntPtr packageDeploymentResult = IntPtr.Zero;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)(*(*(void***)deploymentOperation + 10)))(deploymentOperation, &packageDeploymentResult);
			deploymentResult = packageDeploymentResult;
			return hResult;
		}
	}

	private static string GetDeploymentResultErrorText(IntPtr deploymentResult)
	{
		IntPtr errorText = IntPtr.Zero;

		try
		{
			unsafe
			{
				Marshal.ThrowExceptionForHR(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)(*(*(void***)deploymentResult + 6)))(deploymentResult, &errorText));
			}

			return HStringToString(errorText);
		}
		finally
		{
			_ = WindowsDeleteString(errorText);
		}
	}

	private static int GetDeploymentResultActivityId(IntPtr deploymentResult, out Guid activityId)
	{
		activityId = Guid.Empty;

		unsafe
		{
			Guid resultActivityId = Guid.Empty;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, int>)(*(*(void***)deploymentResult + 7)))(deploymentResult, &resultActivityId);
			activityId = resultActivityId;
			return hResult;
		}
	}

	private static int GetDeploymentResultExtendedErrorCode(IntPtr deploymentResult, out int extendedErrorCode)
	{
		extendedErrorCode = 0;

		unsafe
		{
			int resultExtendedErrorCode = 0;
			int hResult = ((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)(*(*(void***)deploymentResult + 8)))(deploymentResult, &resultExtendedErrorCode);
			extendedErrorCode = resultExtendedErrorCode;
			return hResult;
		}
	}

	private static string HStringToString(IntPtr hString)
	{
		if (hString == IntPtr.Zero)
		{
			return string.Empty;
		}

		unsafe
		{
			char* buffer = WindowsGetStringRawBuffer(hString, out uint length);
			return buffer is null ? string.Empty : new string(buffer, 0, checked((int)length));
		}
	}

	#endregion

	internal const uint INPUT_KEYBOARD = 1;
	internal const uint KEYEVENTF_KEYUP = 0x0002;
	internal const ushort VK_CONTROL = 0x11;
	internal const ushort VK_SHIFT = 0x10;
	internal const ushort VK_KEY_B = 0x42;
	internal const ushort VK_LWIN = 0x5B;


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SendInput(uint cInputs, [In] INPUT[] pInputs, int cbSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getlastinputinfo
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetLastInputInfo(LASTINPUTINFO* plii);


	/// <summary>
	/// Reads the same 32-bit Windows uptime clock used by LASTINPUTINFO.dwTime.
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetTickCount();


	/// <summary>
	/// Reads the elapsed time since the last input in this Windows session, regardless of which app received it.
	/// </summary>
	internal static bool TryGetSessionIdleMilliseconds(out uint idleMilliseconds)
	{
		LASTINPUTINFO lastInput = new() { cbSize = (uint)sizeof(LASTINPUTINFO) };
		if (GetLastInputInfo(&lastInput) == 0)
		{
			idleMilliseconds = 0;
			return false;
		}

		// Sample uptime after the input snapshot. Unsigned subtraction handles a 32-bit tick rollover.
		idleMilliseconds = unchecked(GetTickCount() - lastInput.dwTime);
		return true;
	}


	internal const int ERROR_INSUFFICIENT_BUFFER = 122;
	internal const int ERROR_NONE_MAPPED = 1332;
	internal const int ERROR_TRUSTED_RELATIONSHIP_FAILURE = 1789;


	[LibraryImport("appxalluserstore.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int IsPackageEndOfLife(
		string userSidString,
		string packageFullName,
		[MarshalAs(UnmanagedType.Bool)] ref bool isPackageEndOfLife);


	[LibraryImport("appxalluserstore.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int IsPackageFamilyInUninstallBlocklist(
		string packageFamilyName,
		[MarshalAs(UnmanagedType.Bool)] ref bool isPresent);


	[LibraryImport("winspool.drv", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool EnumPrintersW(uint flags, string? name, uint level, nint printerEnum, uint cbBuf, out uint pcbNeeded, out uint pcReturned);


	[LibraryImport("winspool.drv", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint AddPrinterW(string? name, uint level, nint printer);


	[LibraryImport("winspool.drv")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ClosePrinter(nint printer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetProcessMitigationPolicy(
		PROCESS_MITIGATION_POLICY MitigationPolicy,
		ref PROCESS_MITIGATION_SIDE_CHANNEL_ISOLATION_POLICY lpBuffer,
		nuint dwLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy
	/// The buffer is PVOID because its layout depends on the requested policy, so callers pass a pointer to the policy's structure and that structure's size.
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetProcessMitigationPolicy(
		IntPtr processHandle,
		PROCESS_MITIGATION_POLICY mitigationPolicy,
		void* buffer,
		nuint length);


	[LibraryImport("FirewallAPI.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetworkIsolationGetAppContainerConfig(out uint pdwNumPublicAppCs, out IntPtr appContainerSids);


	[LibraryImport("FirewallAPI.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetworkIsolationSetAppContainerConfig(uint dwNumPublicAppCs, [In] SID_AND_ATTRIBUTES[] appContainerSids);


	[LibraryImport("FirewallAPI.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetworkIsolationSetAppContainerConfig(uint dwNumPublicAppCs, IntPtr appContainerSids);


	[LibraryImport("FirewallAPI.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetworkIsolationEnumAppContainers(
		uint flags,
		out uint pdwNumPublicAppCs,
		out IntPtr appContainers);


	[LibraryImport("FirewallAPI.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void NetworkIsolationFreeAppContainers(IntPtr appContainers);


	[LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DeriveAppContainerSidFromAppContainerName(
		string appContainerName,
		out IntPtr appContainerSid);


	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);


	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);


	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr FreeSid(IntPtr sid);


	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetProcessHeap();


	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nuint HeapSize(IntPtr hHeap, uint dwFlags, IntPtr lpMem);


	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool HeapFree(IntPtr hHeap, uint dwFlags, IntPtr lpMem);


	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool WriteFile(
		IntPtr hFile,
		IntPtr lpBuffer,
		uint nNumberOfBytesToWrite,
		out uint lpNumberOfBytesWritten,
		IntPtr lpOverlapped);


	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeviceIoControl(
			IntPtr hDevice,
			uint dwIoControlCode,
			IntPtr lpInBuffer,
			uint nInBufferSize,
			ref STORAGE_DEVICE_NUMBER lpOutBuffer,
			uint nOutBufferSize,
			out uint lpBytesReturned,
			IntPtr lpOverlapped);


	[LibraryImport("MitigationConfiguration.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int ExportMitigation(string xmlPath);


	[LibraryImport("MitigationConfiguration.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int ImportMitigation(string xmlPath);


	[LibraryImport("MitigationConfiguration.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int ValidateXMLFromManaged(string xmlPath, [MarshalAs(UnmanagedType.Bool)] ref bool result);


	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoInitializeSecurity(
		IntPtr pSecDesc,
		int cAuthSvc,
		IntPtr asAuthSvc,
		IntPtr pReserved1,
		uint dwAuthnLevel,
		uint dwImpLevel,
		IntPtr pAuthList,
		uint dwCapabilities,
		IntPtr pReserved3);


	// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-notifyservicestatuschangew
	internal const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
	internal const uint SERVICE_NOTIFY_STATUS_CHANGE = 2;
	internal const uint SERVICE_NOTIFY_CREATED = 0x00000080;
	internal const uint SERVICE_NOTIFY_DELETED = 0x00000100;
	internal const uint ERROR_SUCCESS = 0;
	internal const uint WAIT_IO_COMPLETION = 0x000000C0;


	[LibraryImport("ADVAPI32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NotifyServiceStatusChangeW(
		IntPtr hService,
		uint dwNotifyMask,
		IntPtr pNotifyBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-sleepex
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SleepEx(uint dwMilliseconds, [MarshalAs(UnmanagedType.Bool)] bool bAlertable);


	[LibraryImport("wlanapi.dll", SetLastError = false)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);


	[LibraryImport("wlanapi.dll", SetLastError = false)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);


	[LibraryImport("wlanapi.dll", SetLastError = false)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WlanEnumInterfaces(IntPtr clientHandle, IntPtr reserved, out IntPtr interfaceList);


	[LibraryImport("wlanapi.dll", SetLastError = false)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WlanGetProfileList(IntPtr clientHandle, ref Guid interfaceGuid, IntPtr reserved, out IntPtr profileList);


	[LibraryImport("wlanapi.dll", SetLastError = false, StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WlanGetProfile(
		IntPtr clientHandle,
		ref Guid interfaceGuid,
		string profileName,
		IntPtr reserved,
		out IntPtr profileXml,
		out uint flags,
		out uint grantedAccess);


	[LibraryImport("wlanapi.dll", SetLastError = false)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void WlanFreeMemory(IntPtr memory);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/pdh/nf-pdh-pdhgetformattedcountervalue
	/// </summary>
	[LibraryImport("PDH")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint PdhGetFormattedCounterValue(
		IntPtr hCounter,
		uint dwFormat,
		out uint lpdwType,
		out PDH_FMT_COUNTERVALUE_DOUBLE pValue);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dxgi/nf-dxgi-createdxgifactory1
	/// </summary>
	[LibraryImport("dxgi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CreateDXGIFactory1(
		in Guid riid,
		out IntPtr ppFactory);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-globalmemorystatusex
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mdmregistration/nf-mdmregistration-isdeviceregisteredwithmanagement
	/// </summary>
	[LibraryImport("MDMRegistration.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int IsDeviceRegisteredWithManagement(
		[MarshalAs(UnmanagedType.Bool)] out bool pfIsDeviceRegisteredWithManagement,
		uint cchUPN,
		IntPtr pszUPN);


	// https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptupdateprotectedstate
	[LibraryImport("crypt32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CryptProtectMemory(nint pDataIn, uint cbDataIn, uint dwFlags);


	[LibraryImport("crypt32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CryptUnprotectMemory(nint pDataIn, uint cbDataIn, uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-coregisterclassobject
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoRegisterClassObject(
		in Guid rclsid,
		IntPtr pUnk,
		uint dwClsContext,
		uint flags,
		out uint lpdwRegister);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-corevokeclassobject
	/// </summary>
	[LibraryImport("OLE32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CoRevokeClassObject(uint dwRegister);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/d3d11/nf-d3d11-d3d11createdevice
	/// </summary>
	[LibraryImport("d3d11.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int D3D11CreateDevice(
		nint pAdapter,
		int DriverType,
		nint Software,
		uint Flags,
		nint pFeatureLevels,
		uint FeatureLevels,
		uint SDKVersion,
		out nint ppDevice,
		nint pFeatureLevel,
		out nint ppImmediateContext);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/windows.graphics.directx.direct3d11.interop/nf-windows-graphics-directx-direct3d11-interop-createdirect3d11devicefromdxgidevice
	/// </summary>
	[LibraryImport("d3d11.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CreateDirect3D11DeviceFromDXGIDevice(nint dxgiDevice, out nint graphicsDevice);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdigetclassdevsw
	/// </summary>
	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SetupDiGetClassDevsW(in Guid classGuid, IntPtr enumerator, IntPtr parentWindow, uint flags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdienumdeviceinterfaces
	/// </summary>
	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetupDiEnumDeviceInterfaces(IntPtr deviceInfoSet, IntPtr deviceInfoData, in Guid interfaceClassGuid, uint memberIndex, ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdigetdeviceinterfacedetailw
	/// </summary>
	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetupDiGetDeviceInterfaceDetailW(IntPtr deviceInfoSet, ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData, void* deviceInterfaceDetailData, uint deviceInterfaceDetailDataSize, out uint requiredSize, IntPtr deviceInfoData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdidestroydeviceinfolist
	/// </summary>
	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/powerbase/nf-powerbase-callntpowerinformation
	/// </summary>
	[LibraryImport("powrprof.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CallNtPowerInformation(int informationLevel, void* inputBuffer, uint inputBufferLength, void* outputBuffer, uint outputBufferLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createroundrectrgn
	/// </summary>
	[LibraryImport("gdi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateRoundRectRgn(int x1, int y1, int x2, int y2, int w, int h);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createrectrgn
	/// </summary>
	[LibraryImport("gdi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateRectRgn(int x1, int y1, int x2, int y2);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-combinergn
	/// </summary>
	[LibraryImport("gdi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CombineRgn(IntPtr hrgnDst, IntPtr hrgnSrc1, IntPtr hrgnSrc2, int iMode);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwindowrgn
	/// The system takes the ownership of the region when this method succeeds, so the region must not be deleted afterwards.
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SetWindowRgn(IntPtr hWnd, IntPtr hRgn, [MarshalAs(UnmanagedType.Bool)] bool bRedraw);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getdpiforwindow
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetDpiForWindow(IntPtr hWnd);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getforegroundwindow
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetForegroundWindow();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getwindowthreadprocessid
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetWindowThreadProcessId(
		IntPtr hWnd,
		out uint lpdwProcessId);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr OpenProcess(
		uint dwDesiredAccess,
		[MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
		uint dwProcessId);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool QueryFullProcessImageNameW(
		IntPtr hProcess,
		uint dwFlags,
		char* lpExeName,
		ref uint lpdwSize);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial ushort RegisterClassExW(in WNDCLASSEXW lpwcx);


	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint CreateWindowExW(
		uint dwExStyle,
		string lpClassName,
		string? lpWindowName,
		uint dwStyle,
		int x,
		int y,
		int nWidth,
		int nHeight,
		nint hWndParent,
		nint hMenu,
		nint hInstance,
		nint lpParam);


	[LibraryImport("USER32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool DestroyWindow(nint hWnd);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);


	[LibraryImport("USER32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool MoveWindow(nint hWnd, int x, int y, int nWidth, int nHeight, [MarshalAs(UnmanagedType.Bool)] bool bRepaint);


	[LibraryImport("USER32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool ShowWindow(nint hWnd, int nCmdShow);


	[LibraryImport("USER32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool RedrawWindow(nint hWnd, nint lprcUpdate, nint hrgnUpdate, uint flags);


	[LibraryImport("USER32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool GetClientRect(nint hWnd, out RECT lpRect);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint LoadCursorW(nint hInstance, nint lpCursorName);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetSysColor(int nIndex);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint SetFocus(nint hWnd);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint GetFocus();


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint SetParent(nint hWndChild, nint hWndNewParent);


	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16)]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool SetWindowTextW(nint hWnd, string lpString);


	[LibraryImport("KERNEL32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint LoadLibraryW(string lpLibFileName);


	[LibraryImport("KERNEL32")]
	[return: MarshalAs(UnmanagedType.Bool)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial bool GetModuleHandleExW(uint dwFlags, nint lpModuleName, out nint phModule);


	[LibraryImport("ADVAPI32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int RegGetValueW(nint hkey, string lpSubKey, string? lpValue, uint dwFlags, uint* pdwType, void* pvData, uint* pcbData);


	[LibraryImport("UXTHEME", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SetWindowTheme(nint hwnd, string pszSubAppName, string? pszSubIdList);


	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetupDiEnumDeviceInfo(nint deviceInfoSet, uint memberIndex, ref SP_DEVINFO_DATA deviceInfoData);


	[LibraryImport("setupapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SetupDiGetDeviceRegistryPropertyW(
		nint deviceInfoSet,
		ref SP_DEVINFO_DATA deviceInfoData,
		uint property,
		out uint propertyRegDataType,
		nint propertyBuffer,
		uint propertyBufferSize,
		out uint requiredSize);


	[LibraryImport("cfgmgr32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CM_Get_DevNode_Status(out uint pulStatus, out uint pulProblemNumber, uint dnDevInst, uint ulFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification
	/// </summary>
	[LibraryImport("cfgmgr32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint CM_Register_Notification(ref CM_NOTIFY_FILTER pFilter, IntPtr pContext, IntPtr pCallback, out IntPtr pNotifyContext);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_unregister_notification
	/// </summary>
	[LibraryImport("cfgmgr32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint CM_Unregister_Notification(IntPtr NotifyContext);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shgetpathfromidlistex
	/// </summary>
	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool SHGetPathFromIDListEx(void* pidl, char* pszPath, uint cchPath, uint uOpts);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetAdaptersAddresses(
		uint Family,
		uint Flags,
		IntPtr Reserved,
		IntPtr AdapterAddresses,
		ref uint SizePointer);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getinterfaceinfo
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetInterfaceInfo(IntPtr pIfTable, ref uint dwOutBufLen);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-ipreleaseaddress
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint IpReleaseAddress(ref IP_ADAPTER_INDEX_MAP AdapterInfo);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-iprenewaddress
	/// </summary>
	[LibraryImport("Iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint IpRenewAddress(ref IP_ADAPTER_INDEX_MAP AdapterInfo);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winhttp/nf-winhttp-winhttpopen
	/// </summary>
	[LibraryImport("winhttp.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr WinHttpOpen(
		string? pszAgentW,
		uint dwAccessType,
		string? pszProxyW,
		string? pszProxyBypassW,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winhttp/nf-winhttp-winhttpresetautoproxy
	/// </summary>
	[LibraryImport("winhttp.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WinHttpResetAutoProxy(IntPtr hSession, uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winhttp/nf-winhttp-winhttpclosehandle
	/// </summary>
	[LibraryImport("winhttp.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool WinHttpCloseHandle(IntPtr hInternet);


	[LibraryImport("ReInfo.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WinReGetConfig(char* configWinDir, WINRE_CONFIG* config);


	[LibraryImport("ReAgent.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WinReInstall(int enable, Guid* osGuid);


	[LibraryImport("ReAgent.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WinReUnInstall();


	[LibraryImport("wimgapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr WIMCreateFile(char* path, uint access, uint disposition, uint flags, uint compression, uint* creationResult);


	[LibraryImport("wimgapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WIMGetImageInformation(IntPtr image, IntPtr* information, uint* size);


	[LibraryImport("wimgapi.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WIMCloseHandle(IntPtr value);


	[LibraryImport("amsi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int AmsiInitialize(string appName, out nint amsiContext);


	[LibraryImport("amsi.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int AmsiScanBuffer(nint amsiContext, void* buffer, uint length, string contentName, nint amsiSession, out AMSI_RESULT result);


	[LibraryImport("amsi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void AmsiUninitialize(nint amsiContext);


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool AddClipboardFormatListener(nint hwnd);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool RemoveClipboardFormatListener(nint hwnd);


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool OpenClipboard(nint hWndNewOwner);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool CloseClipboard();


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool EmptyClipboard();


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint GetClipboardData(uint uFormat);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool IsClipboardFormatAvailable(uint format);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint GetClipboardOwner();


	[LibraryImport("KERNEL32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint GlobalLock(nint hMem);


	[LibraryImport("KERNEL32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GlobalUnlock(nint hMem);


	[LibraryImport("KERNEL32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nuint GlobalSize(nint hMem);


	[LibraryImport("USER32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool UnregisterClassW(string lpClassName, nint hInstance);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void PostQuitMessage(int nExitCode);


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetMessageW(out MSG lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint DispatchMessageW(in MSG lpMsg);


	[LibraryImport("KERNEL32", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint GetModuleHandleW(string? lpModuleName);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetClipboardSequenceNumber();


	[LibraryImport("kernelbase.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetPackageFamilyNameFromToken(IntPtr token,
		ref uint packageFamilyNameLength,
		[Out] char[]? packageFamilyName);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwineventhook
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SetWinEventHook(
		uint eventMin,
		uint eventMax,
		IntPtr hmodWinEventProc,
		IntPtr pfnWinEventProc,
		uint idProcess,
		uint idThread,
		uint dwFlags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-unhookwinevent
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool UnhookWinEvent(IntPtr hWinEventHook);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getcursorpos
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetCursorPos(out POINT lpPoint);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getwindowrect
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetWindowRect(IntPtr hWnd, out RECT lpRect);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-msgwaitformultipleobjects
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint MsgWaitForMultipleObjects(
		uint nCount,
		in nint pHandles,
		[MarshalAs(UnmanagedType.Bool)] bool fWaitAll,
		uint dwMilliseconds,
		uint dwWakeMask);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-peekmessagew
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool PeekMessageW(
		out MSG lpMsg,
		nint hWnd,
		uint wMsgFilterMin,
		uint wMsgFilterMax,
		uint wRemoveMsg);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shappbarmessage
	/// </summary>
	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nuint SHAppBarMessage(uint dwMessage, ref APPBARDATA pData);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/dwmapi/nf-dwmapi-dwmenableblurbehindwindow
	/// </summary>
	[LibraryImport("dwmapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int DwmEnableBlurBehindWindow(IntPtr hWnd, DWM_BLURBEHIND* pBlurBehind);


	[LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetVolumeInformationW(string root, char* volumeName, uint volumeNameSize, uint* serial, uint* maxComponent, uint* flags, char* fileSystemName, uint fileSystemNameSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetFileInformationByHandleEx(nint handle, int infoClass, void* output, uint size);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-openfilebyid
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint OpenFileById(nint volumeHint, FILE_ID_DESCRIPTOR* fileId, uint desiredAccess, uint shareMode, void* securityAttributes, uint flagsAndAttributes);


	[LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SHParseDisplayName(string name, IntPtr bindContext, out IntPtr pidl, uint attributes, IntPtr returnedAttributes);


	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SHBindToParent(IntPtr pidl, in Guid iid, out IntPtr parent, out IntPtr child);


	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SHOpenFolderAndSelectItems(IntPtr pidlFolder, uint cidl, IntPtr apidl, uint dwFlags);


	/// <summary>
	/// Returns a Win32 error code directly; no GetLastError or runtime marshaling is required.
	/// https://learn.microsoft.com/windows/win32/api/appmodel/nf-appmodel-getapplicationusermodelidfromtoken
	/// </summary>
	[LibraryImport("kernelbase.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetApplicationUserModelIdFromToken(nint token, ref uint length, char* applicationUserModelId);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createcompatibledc
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateCompatibleDC(IntPtr hdc);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-createdibsection
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr CreateDIBSection(IntPtr hdc, in BITMAPINFO pbmi, uint usage, out IntPtr ppvBits, IntPtr hSection, uint offset);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-selectobject
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SelectObject(IntPtr hdc, IntPtr h);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-deletedc
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DeleteDC(IntPtr hdc);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-gdiflush
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GdiFlush();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-drawiconex
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DrawIconEx(IntPtr hdc, int xLeft, int yTop, IntPtr hIcon, int cxWidth, int cyWidth, uint istepIfAniCur, IntPtr hbrFlickerFreeDraw, uint diFlags);


	/// <summary>
	/// Creates an owned icon from the shared image list. Release it with DestroyIcon.
	/// https://learn.microsoft.com/windows/win32/api/commctrl/nf-commctrl-imagelist_geticon
	/// </summary>
	[LibraryImport("comctl32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr ImageList_GetIcon(IntPtr himl, int i, uint flags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/wingdi/nf-wingdi-getdibits
	/// </summary>
	[LibraryImport("gdi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int GetDIBits(IntPtr hdc, IntPtr hbm, uint start, uint cLines, void* lpvBits, ref BITMAPINFO lpbmi, uint usage);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shobjidl_core/nf-shobjidl_core-shcreateitemfromparsingname
	/// </summary>
	[LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int SHCreateItemFromParsingName(string pszPath, IntPtr pbc, in Guid riid, out IntPtr ppv);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void* VirtualAlloc(void* address, nuint size, uint allocationType, uint protect);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualfree
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool VirtualFree(void* address, nuint size, uint freeType);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-flushviewoffile
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool FlushViewOfFile(void* baseAddress, nuint numberOfBytesToFlush);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-prefetchvirtualmemory
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool PrefetchVirtualMemory(IntPtr process, nuint numberOfEntries, WIN32_MEMORY_RANGE_ENTRY* virtualAddresses, uint flags);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mssip/nf-mssip-cryptsipgetsigneddatamsg
	/// </summary>
	[LibraryImport("crypt32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CryptSIPGetSignedDataMsg(SIP_SUBJECTINFO* subject, uint* encoding, uint index, uint* size, byte* data);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/mssip/nf-mssip-cryptsipremovesigneddatamsg
	/// </summary>
	[LibraryImport("crypt32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int CryptSIPRemoveSignedDataMsg(SIP_SUBJECTINFO* subject, uint index);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-shcreatememstream
	/// </summary>
	[LibraryImport("shlwapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr SHCreateMemStream(byte* initialData, uint initialSize);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setwindowshookexw
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint SetWindowsHookExW(int idHook, nint lpfn, nint hmod, uint dwThreadId);


	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool UnhookWindowsHookEx(nint hhk);


	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial nint CallNextHookEx(nint hhk, int nCode, nuint wParam, nint lParam);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool VirtualProtect(nint address, nuint size, uint newProtection, out uint oldProtection);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-flushinstructioncache
	/// </summary>
	[LibraryImport("kernel32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool FlushInstructionCache(IntPtr process, nint baseAddress, nuint size);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthngetapiversionnumber
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint WebAuthNGetApiVersionNumber();


	/// <summary>
	/// Blocks until the user finishes or cancels the Windows Security prompt, so it must not be called on the UI thread.
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatormakecredential
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WebAuthNAuthenticatorMakeCredential(
		IntPtr hWnd,
		WEBAUTHN_RP_ENTITY_INFORMATION* pRpInformation,
		WEBAUTHN_USER_ENTITY_INFORMATION* pUserInformation,
		WEBAUTHN_COSE_CREDENTIAL_PARAMETERS* pPubKeyCredParams,
		WEBAUTHN_CLIENT_DATA* pWebAuthNClientData,
		WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS* pWebAuthNMakeCredentialOptions,
		WEBAUTHN_CREDENTIAL_ATTESTATION** ppWebAuthNCredentialAttestation);


	/// <summary>
	/// Blocks until the user finishes or cancels the Windows Security prompt, so it must not be called on the UI thread.
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WebAuthNAuthenticatorGetAssertion(
		IntPtr hWnd,
		char* pwszRpId,
		WEBAUTHN_CLIENT_DATA* pWebAuthNClientData,
		WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS* pWebAuthNGetAssertionOptions,
		WEBAUTHN_ASSERTION** ppWebAuthNAssertion);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthnfreecredentialattestation
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void WebAuthNFreeCredentialAttestation(WEBAUTHN_CREDENTIAL_ATTESTATION* pWebAuthNCredentialAttestation);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthnfreeassertion
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void WebAuthNFreeAssertion(WEBAUTHN_ASSERTION* pWebAuthNAssertion);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthngetcancellationid
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WebAuthNGetCancellationId(Guid* pCancellationId);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthncancelcurrentoperation
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WebAuthNCancelCurrentOperation(Guid* pCancellationId);


	/// <summary>
	/// Returns a static string owned by webauthn.dll; it must not be freed.
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthngeterrorname
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial char* WebAuthNGetErrorName(int hr);


	/// <summary>
	/// Deletes a passkey kept by the platform authenticator, such as Windows Hello.
	/// https://learn.microsoft.com/windows/win32/api/webauthn/nf-webauthn-webauthndeleteplatformcredential
	/// </summary>
	[LibraryImport("webauthn.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int WebAuthNDeletePlatformCredential(uint cbCredentialId, byte* pbCredentialId);


	/// <summary>
	/// Keeps the display and the system from going idle while the calling thread asks for it, or lets them go idle again.
	/// Returns the previous state of the thread, or 0 when it fails.
	/// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate
	/// </summary>
	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SetThreadExecutionState(uint esFlags);


	/// <summary>
	/// Enables or disables mouse and keyboard input to a window. Returns true when the window was disabled before the call.
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-enablewindow
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool EnableWindow(IntPtr hWnd, [MarshalAs(UnmanagedType.Bool)] bool bEnable);


	/// <summary>
	/// Connects a local device, such as a drive letter, to a share, in the logon session of the calling thread's token.
	/// Level 5 takes a USE_INFO_5; level 2 takes a USE_INFO_2, which is what a USE_INFO_5 starts with.
	/// https://learn.microsoft.com/windows/win32/api/lmuse/nf-lmuse-netuseadd
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUseAdd(
		string? servername,
		uint LevelFlags,
		IntPtr buf,
		out uint parm_err
	);


	/// <summary>
	/// Removes a connection from the logon session of the calling thread's token.
	/// https://learn.microsoft.com/windows/win32/api/lmuse/nf-lmuse-netusedel
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUseDel(
		string? UncServerName,
		string UseName,
		uint ForceLevelFlags
	);


	/// <summary>
	/// Lists the connections of the logon session of the calling thread's token. The buffer is released with <see cref="NetApiBufferFree"/>.
	/// https://learn.microsoft.com/windows/win32/api/lmuse/nf-lmuse-netuseenum
	/// </summary>
	[LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NetUseEnum(
		string? UncServerName,
		uint LevelFlags,
		out IntPtr BufPtr,
		uint PreferedMaximumSize,
		out uint EntriesRead,
		out uint TotalEntries,
		ref uint ResumeHandle
	);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify
	/// </summary>
	[LibraryImport("shell32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-broadcastsystemmessagew
	/// </summary>
	[LibraryImport("USER32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial int BroadcastSystemMessageW(uint flags, ref uint lpInfo, uint Msg, nuint wParam, nint lParam);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getshellwindow
	/// </summary>
	[LibraryImport("USER32")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial IntPtr GetShellWindow();


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-duplicatetokenex
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool DuplicateTokenEx(
		IntPtr hExistingToken,
		uint dwDesiredAccess,
		IntPtr lpTokenAttributes,
		int ImpersonationLevel,
		int TokenType,
		out IntPtr phNewToken);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetTokenInformation(
		IntPtr TokenHandle,
		int TokenInformationClass,
		void* TokenInformation,
		uint TokenInformationLength,
		out uint ReturnLength);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool ImpersonateLoggedOnUser(IntPtr hToken);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself
	/// </summary>
	[LibraryImport("ADVAPI32", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool RevertToSelf();


	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetPerTcpConnectionEStats(MIB_TCPROW_OWNER_PID* row, int type, void* rw, uint rwVersion, uint rwSize,
		TCP_ESTATS_SYN_OPTS_ROS_V0* ros, uint rosVersion, uint rosSize, void* rod, uint rodVersion, uint rodSize);


	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetPerTcp6ConnectionEStats(MIB_TCP6ROW* row, int type, void* rw, uint rwVersion, uint rwSize,
		TCP_ESTATS_SYN_OPTS_ROS_V0* ros, uint rosVersion, uint rosSize, void* rod, uint rodVersion, uint rodSize);


	/// <summary>
	/// Closes an IPv4 TCP connection. The row begins with the same fields as MIB_TCPROW.
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-settcpentry
	/// </summary>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SetTcpEntry(MIB_TCPROW_OWNER_PID* row);


	/// <summary>
	/// The undocumented function that SetTcpEntry itself calls. Unlike SetTcpEntry, it accepts IPv6 connections.
	/// </summary>
	[LibraryImport("nsi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint NsiSetAllParameters(uint store, uint action, void* moduleId, uint objectId, void* key, uint keySize, void* readWrite, uint readWriteSize);


	[LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint StartTraceW(out ulong handle, string name, EVENT_TRACE_PROPERTIES* properties);


	[LibraryImport("advapi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint EnableTraceEx2(ulong handle, in Guid provider, uint controlCode, byte level, ulong matchAnyKeyword,
		ulong matchAllKeyword, uint timeout, void* parameters);


	[LibraryImport("advapi32.dll", SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial ulong OpenTraceW(EVENT_TRACE_LOGFILEW* logFile);


	[LibraryImport("advapi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint ProcessTrace(ulong* handles, uint count, void* startTime, void* endTime);


	[LibraryImport("advapi32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint CloseTrace(ulong handle);


	[LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint ControlTraceW(ulong handle, string? name, EVENT_TRACE_PROPERTIES* properties, uint controlCode);


	[LibraryImport("kernel32.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	internal static partial bool GetProcessTimes(nint process, out long creationTime, out long exitTime, out long kernelTime, out long userTime);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-initializeunicastipaddressentry
	/// </summary>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial void InitializeUnicastIpAddressEntry(out MIB_UNICASTIPADDRESS_ROW row);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getunicastipaddressentry
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint GetUnicastIpAddressEntry(ref MIB_UNICASTIPADDRESS_ROW row);


	/// <summary>
	/// Adds an address that is not persistent: it is gone after a restart, and it does not change the stored configuration of the adapter.
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint CreateUnicastIpAddressEntry(in MIB_UNICASTIPADDRESS_ROW row);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-setunicastipaddressentry
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SetUnicastIpAddressEntry(in MIB_UNICASTIPADDRESS_ROW row);


	/// <summary>
	/// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-deleteunicastipaddressentry
	/// </summary>
	/// <returns>NO_ERROR (0) on success</returns>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint DeleteUnicastIpAddressEntry(in MIB_UNICASTIPADDRESS_ROW row);


	/// <summary>
	/// Both IPv4 addresses are in network byte order. The physical address is written to the first bytes of the 8-byte buffer.
	/// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp
	/// </summary>
	/// <returns>NO_ERROR (0) when a device answered for the destination address</returns>
	[LibraryImport("iphlpapi.dll")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	internal static partial uint SendARP(uint destinationAddress, uint sourceAddress, out ulong physicalAddress, ref uint physicalAddressLength);

}
