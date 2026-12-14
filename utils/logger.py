import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from colorama import Fore, Style, init

init(autoreset=True)


class ColorFormatter(logging.Formatter):
    COLORS = {
        logging.INFO: Fore.GREEN,
        logging.WARNING: Fore.YELLOW,
        logging.ERROR: Fore.RED,
        logging.CRITICAL: Fore.RED + Style.BRIGHT,
    }

    def format(self, record):
        color = self.COLORS.get(record.levelno, "")
        message = super().format(record)
        return color + message + Style.RESET_ALL


def setup_logger(
    log_file: str = "watchtower.log",
    log_level: str = "INFO",
    enable_console: bool = True,
    enable_file: bool = True,
) -> logging.Logger:

    logger = logging.getLogger("WatchTower")

    if logger.handlers:
        return logger

    level = getattr(logging, log_level.upper(), logging.INFO)
    logger.setLevel(level)
    logger.propagate = False

    base_formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if enable_console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            ColorFormatter(
                "%(asctime)s | %(levelname)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            ))
        logger.addHandler(console_handler)

    if enable_file:
        file_handler = RotatingFileHandler(
            Path(log_file),
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
        )
        file_handler.setFormatter(base_formatter)
        logger.addHandler(file_handler)

    return logger


def log_scan_results(logger: logging.Logger, results: dict[str, Any]) -> None:
    total_events = 0

    for category, events in results.items():
        for event in events:
            total_events += 1

            severity = event.get("severity", "INFO")
            path = event.get("path") or f"{event.get('key')}\\{event.get('value_name')}"

            message = f"{category.upper()} | {path}"

            if severity == "CRITICAL":
                logger.critical(message)
            elif severity == "WARNING":
                logger.warning(message)
            else:
                logger.info(message)

    if total_events == 0:
        logger.info("No integrity violations detected.")
