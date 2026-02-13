from pathlib import Path
from typing import Any, Dict, List
import yaml

# ===============================
# Default Configuration
# ===============================

DEFAULT_CONFIG: Dict[str, Any] = {
    "monitor": {
        "paths": []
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


def deep_merge(default: Dict[str, Any], override: Dict[str,
                                                       Any]) -> Dict[str, Any]:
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


def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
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


def get_monitor_paths(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return config.get("monitor", {}).get("paths", [])


def get_ignore_patterns(config: Dict[str, Any]) -> List[str]:
    return config.get("ignore", {}).get("patterns", [])


def get_hash_algorithm(config: Dict[str, Any]) -> str:
    return config.get("hashing", {}).get("algorithm", "sha256")


def get_chunk_size(config: Dict[str, Any]) -> int:
    return config.get("hashing", {}).get("chunk_size", 65536)


def get_database_url(config: Dict[str, Any]) -> str:
    return config.get("database", {}).get("url", "sqlite:///watchtower.db")


def should_follow_symlinks(config: Dict[str, Any]) -> bool:
    return config.get("performance", {}).get("follow_symlinks", False)
