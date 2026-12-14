import os
import sys
from pathlib import Path
from typing import Any

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import ctypes
    import ctypes.wintypes
    import winreg

    from core.hashing import hash_bytes

    # Define WIN32_FIND_STREAM_DATA
    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [
            ("StreamSize", ctypes.c_longlong),
            ("cStreamName", ctypes.c_wchar * 296),
        ]

    # Setup Kernel32 API bindings for NTFS stream enumeration
    _k32 = ctypes.windll.kernel32
    _k32.FindFirstStreamW.restype = ctypes.wintypes.HANDLE
    _k32.FindFirstStreamW.argtypes = [
        ctypes.wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
    ]
    _k32.FindNextStreamW.restype = ctypes.wintypes.BOOL
    _k32.FindNextStreamW.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p]
    _k32.FindClose.restype = ctypes.wintypes.BOOL
    _k32.FindClose.argtypes = [ctypes.wintypes.HANDLE]

    _INVALID_HANDLE_VALUE = ctypes.wintypes.HANDLE(-1).value
else:
    winreg = None  # type: ignore


# ==========================================
# Windows File Attributes
# ==========================================

WIN_ATTRIBUTE_MAP = {
    0x00000001: "READONLY",
    0x00000002: "HIDDEN",
    0x00000004: "SYSTEM",
    0x00000010: "DIRECTORY",
    0x00000020: "ARCHIVE",
    0x00000080: "NORMAL",
    0x00000100: "TEMPORARY",
    0x00000400: "REPARSE_POINT",
    0x00000800: "COMPRESSED",
    0x00004000: "ENCRYPTED",
}


def get_windows_file_attributes(file_path: Path | str) -> list[str]:
    """
    Returns list of active Windows attribute names for the given path.
    Example: ['ARCHIVE', 'READONLY']
    """
    if not IS_WINDOWS:
        return []

    try:
        stat_info = os.stat(file_path)
        attr_int = getattr(stat_info, "st_file_attributes", 0)
        attributes = []
        for mask, name in WIN_ATTRIBUTE_MAP.items():
            if attr_int & mask:
                attributes.append(name)
        return sorted(attributes)
    except (OSError, PermissionError):
        return []


# ==========================================
# NTFS Alternate Data Streams (ADS)
# ==========================================


def get_ntfs_alternate_streams(file_path: Path | str) -> list[dict[str, Any]]:
    """
    Detects and inspects NTFS Alternate Data Streams (ADS).
    Ignores the primary default stream '::$DATA'.
    Returns list of dicts: [{'name': stream_name, 'size': size, 'hash': sha256_hash}]
    """
    if not IS_WINDOWS:
        return []

    resolved_path = str(Path(file_path).resolve())
    streams = []

    try:
        data = WIN32_FIND_STREAM_DATA()
        handle = _k32.FindFirstStreamW(resolved_path, 0, ctypes.byref(data), 0)

        if not handle or handle == _INVALID_HANDLE_VALUE:
            return []

        try:
            while True:
                stream_name = data.cStreamName
                stream_size = data.StreamSize

                # The primary stream is '::$DATA'; anything else is an alternate data stream
                if stream_name and stream_name != "::$DATA":
                    stream_hash = None
                    # Attempt to read and hash the stream contents if small enough (< 50MB)
                    if stream_size < 50 * 1024 * 1024:
                        try:
                            # Stream path syntax: file_path:stream_name
                            stream_clean_name = stream_name.split(":$")[0]
                            ads_path = f"{resolved_path}{stream_clean_name}"
                            with open(ads_path, "rb") as sf:
                                stream_content = sf.read()
                                stream_hash = hash_bytes(stream_content)
                        except (OSError, PermissionError):
                            stream_hash = None

                    streams.append({
                        "name": stream_name,
                        "size": stream_size,
                        "hash": stream_hash,
                    })

                if not _k32.FindNextStreamW(handle, ctypes.byref(data)):
                    break
        finally:
            _k32.FindClose(handle)

    except (OSError, PermissionError):
        return []

    return streams


# ==========================================
# Windows Registry Integrity Monitoring (RIM)
# ==========================================

HIVE_MAP = {
    "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
    "HKEY_LOCAL_MACHINE": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
    "HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
    "HKEY_CURRENT_USER": getattr(winreg, "HKEY_CURRENT_USER", None),
    "HKCR": getattr(winreg, "HKEY_CLASSES_ROOT", None),
    "HKEY_CLASSES_ROOT": getattr(winreg, "HKEY_CLASSES_ROOT", None),
    "HKU": getattr(winreg, "HKEY_USERS", None),
    "HKEY_USERS": getattr(winreg, "HKEY_USERS", None),
}


def parse_registry_path(reg_path: str) -> tuple[Any, str]:
    """
    Parses 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
    into (hive_handle, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run').
    """
    normalized = reg_path.replace("/", "\\").strip("\\")
    parts = normalized.split("\\", 1)
    hive_name = parts[0].upper()
    subkey_path = parts[1] if len(parts) > 1 else ""

    hive_handle = HIVE_MAP.get(hive_name)
    if not hive_handle:
        raise ValueError(f"Unknown registry hive: {hive_name}")

    return hive_handle, subkey_path


def scan_registry_key(reg_path: str) -> dict[str, Any]:
    """
    Reads all values in a specific registry key.
    Returns:
    {
        value_name: {
            'type': int,
            'data': str,
            'hash': str
        }
    }
    """
    if not IS_WINDOWS:
        return {}

    try:
        hive, subkey = parse_registry_path(reg_path)
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            _, count_values, _ = winreg.QueryInfoKey(key)
            results = {}

            for i in range(count_values):
                name, data, val_type = winreg.EnumValue(key, i)
                data_repr = str(data)
                data_hash = hash_bytes(data_repr.encode("utf-8", errors="replace"))

                results[name] = {
                    "type": val_type,
                    "data": data_repr,
                    "hash": data_hash,
                }

            return results
    except (OSError, ValueError, PermissionError):
        return {}


def scan_registry_keys(keys_list: list[str]) -> dict[str, dict[str, Any]]:
    """
    Scans multiple registry paths and aggregates results.
    Returns { reg_path: { value_name: {...} } }
    """
    if not IS_WINDOWS:
        return {}

    all_keys = {}
    for key_path in keys_list:
        values = scan_registry_key(key_path)
        all_keys[key_path] = values
    return all_keys


def compare_registry_scans(
    baseline: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """
    Compares two registry scan snapshots.
    Returns:
    {
        'added': [...],
        'deleted': [...],
        'modified': [...]
    }
    """
    results: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "deleted": [],
        "modified": [],
    }

    all_keys = set(baseline.keys()) | set(current.keys())

    for key in all_keys:
        base_vals = baseline.get(key, {})
        curr_vals = current.get(key, {})

        base_names = set(base_vals.keys())
        curr_names = set(curr_vals.keys())

        # Added registry values
        for name in curr_names - base_names:
            results["added"].append({
                "key": key,
                "value_name": name,
                "data": curr_vals[name].get("data"),
                "severity": "CRITICAL",
            })

        # Deleted registry values
        for name in base_names - curr_names:
            results["deleted"].append({
                "key": key,
                "value_name": name,
                "data": base_vals[name].get("data"),
                "severity": "WARNING",
            })

        # Modified registry values
        for name in base_names & curr_names:
            b_info = base_vals[name]
            c_info = curr_vals[name]
            if b_info.get("hash") != c_info.get("hash") or b_info.get("data") != c_info.get("data"):
                results["modified"].append({
                    "key": key,
                    "value_name": name,
                    "old_data": b_info.get("data"),
                    "new_data": c_info.get("data"),
                    "severity": "CRITICAL",
                })

    return results
