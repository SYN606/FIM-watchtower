import argparse
import sys
from typing import Any

from core.comparator import compare_scans
from core.scanner import scan_directory
from core.windows import (
    IS_WINDOWS,
    compare_registry_scans,
    scan_registry_keys,
)
from storage.database import (
    baseline_exists,
    get_latest_registry_scan,
    get_latest_scan,
    init_db,
    save_scan,
)
from utils.config_loader import (
    get_hash_algorithm,
    get_ignore_patterns,
    get_monitor_paths,
    get_registry_keys,
    load_config,
    should_scan_ads,
)
from utils.logger import log_scan_results, setup_logger
from utils.report import export_json_report


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="WatchTower - File Integrity Monitoring System"
    )

    parser.add_argument("--init", action="store_true", help="Create initial scan snapshot")
    parser.add_argument("--scan", action="store_true", help="Run integrity scan")
    parser.add_argument("--watch", action="store_true", help="Real-time monitoring mode")
    parser.add_argument("--json", action="store_true", help="Export JSON report")

    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional directories to scan (overrides config.yaml)"
    )

    return parser.parse_args()


def build_monitor_entries(config: dict[str, Any], cli_paths: list[str]):
    if cli_paths:
        return [
            {
                "name": f"cli_target_{i}",
                "path": path,
                "recursive": True,
                "severity": "normal",
            }
            for i, path in enumerate(cli_paths, start=1)
        ]

    return get_monitor_paths(config)


def perform_scan(
    monitor_entries,
    config: dict[str, Any],
    logger,
) -> dict[str, dict[str, Any]]:

    ignore_patterns = get_ignore_patterns(config)
    algorithm = get_hash_algorithm(config)
    scan_ads = should_scan_ads(config)

    follow_symlinks = config.get("performance", {}).get("follow_symlinks", False)
    ignore_hidden = config.get("ignore", {}).get("hidden_files", False)

    combined_results: dict[str, dict[str, Any]] = {}

    from pathlib import Path
    
    for entry in monitor_entries:
        name = entry.get("name", "unnamed")
        path = entry.get("path")
        recursive = entry.get("recursive", True)

        if not path:
            continue

        if not Path(path).exists():
            logger.warning(f"Skipping [{name}] -> {path}: Path does not exist.")
            continue

        logger.info(f"Scanning [{name}] -> {path}")

        try:
            scan_results = scan_directory(
                directory=path,
                ignore_patterns=ignore_patterns,
                recursive=recursive,
                algorithm=algorithm,
                follow_symlinks=follow_symlinks,
                ignore_hidden=ignore_hidden,
                scan_ads=scan_ads,
            )
            combined_results.update(scan_results)
        except FileNotFoundError as e:
            logger.error(f"Failed to scan {path}: {e}")

    return combined_results


def main():
    args = parse_arguments()
    config = load_config()

    logger = setup_logger(
        log_file="watchtower.log",
        log_level=config.get("alerts", {}).get("log_level", "INFO"),
        enable_console=config.get("alerts", {}).get("console", True),
        enable_file=config.get("alerts", {}).get("log_file", True),
    )

    init_db()

    monitor_entries = build_monitor_entries(config, args.paths)

    if not monitor_entries:
        logger.error("No monitor paths configured.")
        sys.exit(1)

    if args.init:
        logger.info("Creating initial scan snapshot...")
        scan_data = perform_scan(monitor_entries, config, logger)

        reg_data = {}
        if IS_WINDOWS:
            reg_keys = get_registry_keys(config)
            if reg_keys:
                logger.info(f"Scanning Windows Registry keys ({len(reg_keys)} configured)...")
                reg_data = scan_registry_keys(reg_keys)

        scan_id = save_scan(scan_data, registry=reg_data)
        logger.info(f"Initial scan saved (scan_id={scan_id}).")
        return

    if args.scan:
        if not baseline_exists():
            logger.error("No previous scan found. Run with --init first.")
            sys.exit(1)

        logger.info("Running integrity scan...")

        current_scan = perform_scan(monitor_entries, config, logger)
        previous_scan = get_latest_scan()

        critical_paths = [
            entry["path"]
            for entry in monitor_entries
            if entry.get("severity") == "critical"
        ]

        results = compare_scans(
            baseline=previous_scan,
            current=current_scan,
            critical_paths=critical_paths,
        )

        current_reg = {}
        if IS_WINDOWS:
            reg_keys = get_registry_keys(config)
            if reg_keys:
                logger.info("Scanning Windows Registry keys...")
                current_reg = scan_registry_keys(reg_keys)
                previous_reg = get_latest_registry_scan()
                reg_diff = compare_registry_scans(previous_reg, current_reg)
                if reg_diff.get("added"):
                    results["registry_added"] = reg_diff["added"]
                if reg_diff.get("deleted"):
                    results["registry_deleted"] = reg_diff["deleted"]
                if reg_diff.get("modified"):
                    results["registry_modified"] = reg_diff["modified"]

        log_scan_results(logger, results)

        if args.json:
            report_path = export_json_report(results)
            logger.info(f"JSON report saved at {report_path}")

        new_scan_id = save_scan(current_scan, registry=current_reg)
        logger.info(f"Scan completed and saved (scan_id={new_scan_id}).")
        return

    if args.watch:
        from realtime.watcher import start_watch

        logger.info("Starting real-time monitoring...")
        
        from pathlib import Path
        
        paths_to_watch = []
        for entry in monitor_entries:
            name = entry.get("name", "unnamed")
            path = entry.get("path")
            if path:
                if Path(path).exists():
                    logger.info(f"Configured [{name}] -> {path}")
                    paths_to_watch.append(path)
                else:
                    logger.warning(f"Skipping [{name}] -> {path}: Path does not exist.")

        if paths_to_watch:
            start_watch(paths_to_watch, logger)
        else:
            logger.error("No valid paths to watch.")
            
        return

    logger.warning("No mode selected. Use --init, --scan, or --watch.")


if __name__ == "__main__":
    main()
