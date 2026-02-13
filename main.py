import argparse
import sys
from typing import Dict, Any, List

from storage.database import init_db, save_scan, get_latest_scan, baseline_exists
from core.scanner import scan_directory
from core.comparator import compare_scans
from utils.logger import setup_logger, log_scan_results
from utils.config_loader import (
    load_config,
    get_monitor_paths,
    get_ignore_patterns,
    get_hash_algorithm,
    get_chunk_size,
)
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


def build_monitor_entries(config: Dict[str, Any], cli_paths: List[str]):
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
    config: Dict[str, Any],
    logger,
) -> Dict[str, Dict[str, Any]]:

    ignore_patterns = get_ignore_patterns(config)
    algorithm = get_hash_algorithm(config)
    chunk_size = get_chunk_size(config)

    follow_symlinks = config.get("performance", {}).get("follow_symlinks", False)
    ignore_hidden = config.get("ignore", {}).get("hidden_files", False)

    combined_results: Dict[str, Dict[str, Any]] = {}

    for entry in monitor_entries:
        name = entry.get("name", "unnamed")
        path = entry.get("path")
        recursive = entry.get("recursive", True)

        if not path:
            continue

        logger.info(f"Scanning [{name}] -> {path}")

        scan_results = scan_directory(
            directory=path,
            ignore_patterns=ignore_patterns,
            recursive=recursive,
            algorithm=algorithm,
            follow_symlinks=follow_symlinks,
            ignore_hidden=ignore_hidden,
        )

        combined_results.update(scan_results)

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
        scan_id = save_scan(scan_data)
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

        log_scan_results(logger, results)

        if args.json:
            report_path = export_json_report(results)
            logger.info(f"JSON report saved at {report_path}")

        new_scan_id = save_scan(current_scan)
        logger.info(f"Scan completed and saved (scan_id={new_scan_id}).")
        return

    if args.watch:
        from realtime.watcher import start_watch

        logger.info("Starting real-time monitoring...")

        for entry in monitor_entries:
            name = entry.get("name", "unnamed")
            path = entry.get("path")

            logger.info(f"Watching [{name}] -> {path}")
            start_watch(path, logger) # type: ignore

        return

    logger.warning("No mode selected. Use --init, --scan, or --watch.")


if __name__ == "__main__":
    main()
