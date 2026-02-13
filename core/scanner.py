import os
import stat
import fnmatch
from pathlib import Path
from typing import Dict, Any, List, Optional

from core.hashing import calculate_file_hash

# ===============================
# Permission Formatter
# ===============================


def get_file_permissions(file_path: Path) -> str:
    try:
        return stat.filemode(file_path.stat().st_mode)
    except OSError:
        return "unknown"


# ===============================
# Ignore Logic
# ===============================


def should_ignore(path: Path,
                  ignore_patterns: List[str],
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
) -> Optional[Dict[str, Any]]:

    try:
        stat_info = file_path.stat()

        file_hash = calculate_file_hash(file_path, algorithm)
        if file_hash is None:
            return None

        return {
            "hash": file_hash,
            "size": stat_info.st_size,
            "mtime": stat_info.st_mtime,
            "permissions": get_file_permissions(file_path),
        }

    except (PermissionError, OSError):
        return None


# ===============================
# Core Scan Function
# ===============================


def scan_directory(
    directory: str | Path,
    ignore_patterns: Optional[List[str]] = None,
    recursive: bool = True,
    algorithm: str = "sha256",
    follow_symlinks: bool = False,
    ignore_hidden: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """
    Advanced directory scanner.

    Returns:
    {
        file_path: {
            hash,
            size,
            mtime,
            permissions
        }
    }
    """

    directory = Path(directory)
    results: Dict[str, Dict[str, Any]] = {}

    if not directory.exists():
        raise FileNotFoundError(f"Directory does not exist: {directory}")

    ignore_patterns = ignore_patterns or []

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

                metadata = collect_metadata(file_path, algorithm)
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

                metadata = collect_metadata(item, algorithm)
                if metadata:
                    results[str(item)] = metadata

    return results
