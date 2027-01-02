"""The few Windows calls that the standard library does not offer."""

import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes
    from pathlib import Path

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _GENERIC_READ = 0x8000_0000
    _OPEN_EXISTING = 3
    _ERROR_SHARING_VIOLATION = 32
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 4
    _SDDL_REVISION = 1

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL
    _advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPVOID),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        wintypes.LPVOID,
    ]
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    def is_open_anywhere(path: Path) -> bool:
        """Whether any process, this one included, has the file open."""
        handle = _kernel32.CreateFileW(str(path), _GENERIC_READ, 0, None, _OPEN_EXISTING, 0, None)
        if handle == _INVALID_HANDLE:
            code = ctypes.get_last_error()
            if code == _ERROR_SHARING_VIOLATION:
                return True
            raise ctypes.WinError(code)
        _kernel32.CloseHandle(handle)
        return False

    def file_dacl(path: Path) -> str:
        """The discretionary access control list in its SDDL form."""
        descriptor = wintypes.LPVOID()
        code = _advapi32.GetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if code:
            raise ctypes.WinError(code)
        text = wintypes.LPWSTR()
        try:
            if not _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                _SDDL_REVISION,
                _DACL_SECURITY_INFORMATION,
                ctypes.byref(text),
                None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            return text.value or ""
        finally:
            _kernel32.LocalFree(ctypes.cast(text, wintypes.HLOCAL))
            _kernel32.LocalFree(descriptor)
