from pathlib import Path
from typing import Dict, Any, List, Optional


def determine_severity(
    file_path: str,
    critical_paths: Optional[List[str]] = None,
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
        except Exception:
            continue

    return default


def compare_scans(
    baseline: Dict[str, Dict[str, Any]],
    current: Dict[str, Dict[str, Any]],
    critical_paths: Optional[List[str]] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Compares two scan snapshots.

    Returns structured change events:
    {
        "added": [...],
        "deleted": [...],
        "modified": [...],
        "permission_changed": [...],
        "metadata_changed": [...]
    }
    """

    results: Dict[str, List[Dict[str, Any]]] = {
        "added": [],
        "deleted": [],
        "modified": [],
        "permission_changed": [],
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
            continue

        if perm_changed:
            results["permission_changed"].append({
                "path":
                path,
                "severity":
                severity,
                "old_permissions":
                base_meta["permissions"],
                "new_permissions":
                curr_meta["permissions"],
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
