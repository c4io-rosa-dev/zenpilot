"""Windows-only process helpers, built on ctypes so zenpilot needs no extra dependencies.

The Restart Manager tells which process holds a file (Zen's profile lock), GetExtendedTcpTable which
process listens on a port, and a process's token whose user it runs as.
"""

import ctypes
import socket
from ctypes import wintypes
from pathlib import Path

_ERROR_MORE_DATA = 234
_ERROR_INSUFFICIENT_BUFFER = 122
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1  # TOKEN_INFORMATION_CLASS.TokenUser
_TCP_TABLE_OWNER_PID_LISTENER = 3

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
_advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
    wintypes.ULONG,
    ctypes.c_int,
    wintypes.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD


class _RmUniqueProcess(ctypes.Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]


class _RmProcessInfo(ctypes.Structure):
    _fields_ = [
        ("Process", _RmUniqueProcess),
        ("strAppName", wintypes.WCHAR * 256),
        ("strServiceShortName", wintypes.WCHAR * 64),
        ("ApplicationType", ctypes.c_int),
        ("AppStatus", wintypes.ULONG),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


def file_holders(path: Path) -> list[int]:
    """Pids of the processes that have `path` open, asked of the Windows Restart Manager."""
    rm = ctypes.WinDLL("rstrtmgr")
    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(33)
    if rm.RmStartSession(ctypes.byref(session), 0, key):
        return []
    try:
        files = (wintypes.LPCWSTR * 1)(str(path))
        if rm.RmRegisterResources(session, 1, files, 0, None, 0, None):
            return []
        needed, count, reasons = wintypes.UINT(), wintypes.UINT(0), wintypes.DWORD()
        infos = None
        for _ in range(5):  # the list can grow between calls
            err = rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), infos, ctypes.byref(reasons))
            if err == 0:
                return [infos[i].Process.dwProcessId for i in range(count.value)] if infos else []
            if err != _ERROR_MORE_DATA:
                return []
            infos = (_RmProcessInfo * needed.value)()
            count.value = needed.value
        return []
    finally:
        rm.RmEndSession(session)


class _TcpRow(ctypes.Structure):  # MIB_TCPROW_OWNER_PID
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _Tcp6Row(ctypes.Structure):  # MIB_TCP6ROW_OWNER_PID
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _listeners(family: int, row: type[ctypes.Structure]) -> list[tuple[int, int]]:
    """(port, pid) of every TCP socket of this address family that listens."""
    size = wintypes.DWORD(0)
    buf = None
    for _ in range(5):  # the table can grow between calls
        err = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, _TCP_TABLE_OWNER_PID_LISTENER, 0)
        if err == 0:
            break
        if err != _ERROR_INSUFFICIENT_BUFFER:
            raise OSError(err, "GetExtendedTcpTable failed")
        buf = ctypes.create_string_buffer(size.value)
    else:
        raise OSError(_ERROR_INSUFFICIENT_BUFFER, "GetExtendedTcpTable kept growing")
    if buf is None:
        return []
    count = wintypes.DWORD.from_buffer(buf).value
    rows = (row * count).from_buffer(buf, ctypes.sizeof(wintypes.DWORD))
    # The port is in network byte order in the low 16 bits.
    return [(socket.ntohs(r.dwLocalPort & 0xFFFF), r.dwOwningPid) for r in rows]


def listening_pids(port: int) -> set[int]:
    """Pids of the processes listening on TCP port, over IPv4 or IPv6."""
    found = _listeners(socket.AF_INET, _TcpRow) + _listeners(socket.AF_INET6, _Tcp6Row)
    return {pid for p, pid in found if p == port}


def _open(pid: int) -> int | None:
    handle = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    return handle or None


def image(pid: int) -> str | None:
    """The full path of the process's executable, or None if it can't be read."""
    if not (handle := _open(pid)):
        return None
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return None
        return buf.value
    finally:
        _kernel32.CloseHandle(handle)


def _token_user(process: int) -> ctypes.Array | None:
    """The TOKEN_USER of a process handle's token, whose first field points at the user's SID."""
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        size = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        if not size.value:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(token, _TOKEN_USER, buf, size, ctypes.byref(size)):
            return None
        return buf
    finally:
        _kernel32.CloseHandle(token)


def _sid(token_user: ctypes.Array) -> int:
    return ctypes.c_void_p.from_buffer(token_user).value  # TOKEN_USER.User.Sid


def runs_as_me(pid: int) -> bool:
    """Whether the process runs as this user. False when Windows won't say, as for another user's."""
    if not (handle := _open(pid)):
        return False
    try:
        theirs = _token_user(handle)
    finally:
        _kernel32.CloseHandle(handle)
    mine = _token_user(_kernel32.GetCurrentProcess())
    return bool(theirs and mine and _advapi32.EqualSid(_sid(theirs), _sid(mine)))
