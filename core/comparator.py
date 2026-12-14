from pathlib import Path
from typing import Any


def determine_severity(
    file_path: str,
    critical_paths: list[str] | None = None,
    default: str = "WARNING",
) -> str:
    """
    Determines severity based on configured critical paths.
    """

    if not critical_paths:
        return default

    path = Path(file_path)

    for critical in critical_paths:
        try:
            if path.resolve().as_posix().startswith(
                    Path(critical).resolve().as_posix()):
                return "CRITICAL"
        except (OSError, ValueError):
            continue

    return default


def compare_scans(
    baseline: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
    critical_paths: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """
    Compares two scan snapshots.

    Returns structured change events:
    {
        "added": [...],
        "deleted": [...],
        "modified": [...],
        "permission_changed": [...],
        "attributes_changed": [...],
        "streams_changed": [...],
        "metadata_changed": [...]
    }
    """

    results: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "deleted": [],
        "modified": [],
        "permission_changed": [],
        "attributes_changed": [],
        "streams_changed": [],
        "metadata_changed": [],
    }

    baseline_paths = set(baseline.keys())
    current_paths = set(current.keys())

    added_files = current_paths - baseline_paths
    deleted_files = baseline_paths - current_paths
    common_files = baseline_paths & current_paths

    for path in added_files:
        severity = determine_severity(path, critical_paths)
        results["added"].append({
            "path": path,
            "severity": severity,
        })

    for path in deleted_files:
        severity = determine_severity(path, critical_paths)
        results["deleted"].append({
            "path": path,
            "severity": severity,
        })

    for path in common_files:
        base_meta = baseline[path]
        curr_meta = current[path]
        severity = determine_severity(path, critical_paths)

        hash_changed = base_meta["hash"] != curr_meta["hash"]
        perm_changed = base_meta["permissions"] != curr_meta["permissions"]
        size_changed = base_meta["size"] != curr_meta["size"]
        mtime_changed = base_meta["mtime"] != curr_meta["mtime"]

        if hash_changed:
            results["modified"].append({
                "path": path,
                "severity": severity,
                "old_hash": base_meta["hash"],
                "new_hash": curr_meta["hash"],
                "old_size": base_meta["size"],
                "new_size": curr_meta["size"],
            })

        if perm_changed:
            old_perm = base_meta["permissions"]
            new_perm = curr_meta["permissions"]

            # Check if change was specifically Windows attributes or NTFS streams
            ads_changed = ("ADS:" in old_perm or "ADS:" in new_perm) and (
                "ADS:" not in old_perm or "ADS:" not in new_perm or
                old_perm.split("ADS:")[1] != new_perm.split("ADS:")[1]
            )
            attr_changed = ("ATTR:" in old_perm or "ATTR:" in new_perm) and (
                "ATTR:" not in old_perm or "ATTR:" not in new_perm or
                old_perm.split("ATTR:")[1].split(" ")[0] != new_perm.split("ATTR:")[1].split(" ")[0]
            )

            if ads_changed:
                results["streams_changed"].append({
                    "path": path,
                    "severity": "CRITICAL",  # ADS changes on Windows are high risk
                    "old_permissions": old_perm,
                    "new_permissions": new_perm,
                })

            if attr_changed:
                results["attributes_changed"].append({
                    "path": path,
                    "severity": severity,
                    "old_permissions": old_perm,
                    "new_permissions": new_perm,
                })

            if not ads_changed and not attr_changed:
                results["permission_changed"].append({
                    "path": path,
                    "severity": severity,
                    "old_permissions": old_perm,
                    "new_permissions": new_perm,
                })

        if size_changed or mtime_changed:
            results["metadata_changed"].append({
                "path": path,
                "severity": severity,
                "old_size": base_meta["size"],
                "new_size": curr_meta["size"],
                "old_mtime": base_meta["mtime"],
                "new_mtime": curr_meta["mtime"],
            })

    return results
