import fnmatch
import os
import stat
from pathlib import Path
from typing import Any

from core.hashing import calculate_file_hash
from core.windows import (
    IS_WINDOWS,
    get_ntfs_alternate_streams,
    get_windows_file_attributes,
)

# ===============================
# Permission Formatter
# ===============================


def get_file_permissions(file_path: Path, scan_ads: bool = True) -> str:
    try:
        mode_str = stat.filemode(file_path.stat().st_mode)
        if IS_WINDOWS:
            details = []
            win_attrs = get_windows_file_attributes(file_path)
            if win_attrs:
                details.append(f"ATTR:[{','.join(win_attrs)}]")

            if scan_ads:
                streams = get_ntfs_alternate_streams(file_path)
                if streams:
                    stream_names = [s["name"] for s in streams]
                    details.append(f"ADS:[{','.join(stream_names)}]")

            if details:
                return f"{mode_str} {' '.join(details)}"

        return mode_str
    except OSError:
        return "unknown"


# ===============================
# Ignore Logic
# ===============================


def should_ignore(path: Path,
                  ignore_patterns: list[str],
                  ignore_hidden: bool = False) -> bool:

    # Hidden files
    if ignore_hidden and path.name.startswith("."):
        return True

    for pattern in ignore_patterns:
        if fnmatch.fnmatch(path.name, pattern):
            return True
        if fnmatch.fnmatch(str(path), pattern):
            return True

    return False


# ===============================
# Metadata Collector
# ===============================


def collect_metadata(
    file_path: Path,
    algorithm: str,
    scan_ads: bool = True,
) -> dict[str, Any] | None:

    try:
        stat_info = file_path.stat()

        file_hash = calculate_file_hash(file_path, algorithm)
        if file_hash is None:
            return None

        metadata: dict[str, Any] = {
            "hash": file_hash,
            "size": stat_info.st_size,
            "mtime": stat_info.st_mtime,
            "permissions": get_file_permissions(file_path, scan_ads=scan_ads),
        }

        if IS_WINDOWS:
            metadata["attributes"] = get_windows_file_attributes(file_path)
            if scan_ads:
                streams = get_ntfs_alternate_streams(file_path)
                if streams:
                    metadata["streams"] = streams

        return metadata

    except (PermissionError, OSError):
        return None


# ===============================
# Core Scan Function
# ===============================


def scan_directory(
    directory: str | Path,
    ignore_patterns: list[str] | None = None,
    recursive: bool = True,
    algorithm: str = "sha256",
    follow_symlinks: bool = False,
    ignore_hidden: bool = False,
    scan_ads: bool = True,
) -> dict[str, dict[str, Any]]:
    """
    Advanced directory scanner.

    Returns:
    {
        file_path: {
            hash,
            size,
            mtime,
            permissions,
            [attributes],
            [streams]
        }
    }
    """

    directory = Path(directory)
    results: dict[str, dict[str, Any]] = {}

    if not directory.exists():
        raise FileNotFoundError(f"Path does not exist: {directory}")

    ignore_patterns = ignore_patterns or []

    if directory.is_file():
        if not should_ignore(directory, ignore_patterns, ignore_hidden):
            metadata = collect_metadata(directory, algorithm, scan_ads=scan_ads)
            if metadata:
                results[str(directory)] = metadata
        return results

    # ===============================
    # Recursive Mode
    # ===============================

    if recursive:
        walker = os.walk(directory, followlinks=follow_symlinks)

        for root, dirs, files in walker:
            root_path = Path(root)

            # Filter directories in-place
            dirs[:] = [
                d for d in dirs
                if not should_ignore(root_path /
                                     d, ignore_patterns, ignore_hidden)
            ]

            for file in files:
                file_path = root_path / file

                if should_ignore(file_path, ignore_patterns, ignore_hidden):
                    continue

                if not follow_symlinks and file_path.is_symlink():
                    continue

                metadata = collect_metadata(file_path, algorithm, scan_ads=scan_ads)
                if metadata:
                    results[str(file_path)] = metadata

    # ===============================
    # Non-Recursive Mode
    # ===============================

    else:
        for item in directory.iterdir():
            if item.is_file():

                if should_ignore(item, ignore_patterns, ignore_hidden):
                    continue

                if not follow_symlinks and item.is_symlink():
                    continue

                metadata = collect_metadata(item, algorithm, scan_ads=scan_ads)
                if metadata:
                    results[str(item)] = metadata

    return results
