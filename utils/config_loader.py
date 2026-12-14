import os
import sys
from pathlib import Path
from typing import Any

import yaml

IS_WINDOWS = sys.platform == "win32"

# ===============================
# Default Configuration
# ===============================

DEFAULT_CONFIG: dict[str, Any] = {
    "monitor": {
        "paths": [
            {
                "path": "%SystemRoot%\\System32\\drivers\\etc" if IS_WINDOWS else "/etc",
                "recursive": True,
                "severity": "critical",
            }
        ]
    },
    "windows": {
        "scan_alternate_data_streams": True,
        "registry_keys": [
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ]
    },
    "ignore": {
        "patterns": [],
        "hidden_files": False,
        "system_files": False,
    },
    "hashing": {
        "algorithm": "sha256",
        "chunk_size": 65536,
    },
    "alerts": {
        "console": True,
        "log_file": True,
        "log_level": "INFO",
    },
    "database": {
        "url": "sqlite:///watchtower.db",
        "auto_initialize": True,
    },
    "performance": {
        "skip_hash_if_metadata_unchanged": True,
        "follow_symlinks": False,
    },
    "security": {
        "protect_baseline": False,
        "strict_permission_check": True,
    }
}

# Deep Merge Utility


def deep_merge(default: dict[str, Any], override: dict[str,
                                                       Any]) -> dict[str, Any]:
    """
    Recursively merge user config into defaults.
    """
    result = default.copy()

    for key, value in override.items():
        if (key in result and isinstance(result[key], dict)
                and isinstance(value, dict)):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value

    return result


# Load Config File


def load_config(config_path: str = "config.yaml") -> dict[str, Any]:
    path = Path(config_path)

    if not path.exists():
        return DEFAULT_CONFIG.copy()

    try:
        with path.open("r") as f:
            user_config = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML configuration: {e}")

    return deep_merge(DEFAULT_CONFIG, user_config)


# Accessors


def get_monitor_paths(config: dict[str, Any]) -> list[dict[str, Any]]:
    raw_paths = config.get("monitor", {}).get("paths", [])
    expanded_paths = []
    for entry in raw_paths:
        item = entry.copy()
        raw_p = item.get("path", "")
        if raw_p:
            item["path"] = os.path.expandvars(os.path.expanduser(raw_p))
        expanded_paths.append(item)
    return expanded_paths


def get_ignore_patterns(config: dict[str, Any]) -> list[str]:
    return config.get("ignore", {}).get("patterns", [])


def get_hash_algorithm(config: dict[str, Any]) -> str:
    return config.get("hashing", {}).get("algorithm", "sha256")


def get_chunk_size(config: dict[str, Any]) -> int:
    return config.get("hashing", {}).get("chunk_size", 65536)


def get_database_url(config: dict[str, Any]) -> str:
    return config.get("database", {}).get("url", "sqlite:///watchtower.db")


def should_follow_symlinks(config: dict[str, Any]) -> bool:
    return config.get("performance", {}).get("follow_symlinks", False)


def get_registry_keys(config: dict[str, Any]) -> list[str]:
    return config.get("windows", {}).get("registry_keys", [])


def should_scan_ads(config: dict[str, Any]) -> bool:
    return config.get("windows", {}).get("scan_alternate_data_streams", True)
