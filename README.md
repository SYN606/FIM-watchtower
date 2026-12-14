# WatchTower

WatchTower is a cross-platform File Integrity Monitoring (FIM) tool written in Python. It creates cryptographic baseline snapshots of configured directories (and Windows Registry keys on Windows), detects unauthorized changes during integrity scans, exports JSON reports, and supports real-time filesystem monitoring.

## Features

- **Baseline & Integrity Scanning**: Captures file hashes (`sha256` by default), sizes, modification times, and permissions, then compares subsequent scans against the latest stored snapshot.
- **Granular Change Detection**: Classifies file changes into `added`, `deleted`, `modified`, `permission_changed`, `attributes_changed`, `streams_changed`, and `metadata_changed`, with `CRITICAL` and `WARNING` severity levels.
- **Real-Time Monitoring**: Watches configured paths for live filesystem events using `watchdog`.
- **Windows-Specific Integrity Checks** (when running on Windows):
  - **NTFS Alternate Data Streams (ADS)**: Enumerates and hashes alternate data streams via `FindFirstStreamW` / `FindNextStreamW`.
  - **Windows File Attributes**: Tracks attributes such as `READONLY`, `HIDDEN`, `SYSTEM`, `ARCHIVE`, etc.
  - **Registry Integrity Monitoring**: Monitors configured registry keys (e.g. `Run` / `RunOnce`) for added, deleted, or modified values.
- **Persistent History**: Stores scan snapshots in SQLite (`watchtower.db`) using SQLAlchemy.
- **Logging & Reporting**: Outputs colorized console logs, writes to a rotating `watchtower.log`, and optionally exports timestamped JSON reports to `reports/`.

## Requirements

- Python `>= 3.14`
- Dependencies listed in `pyproject.toml` / `requirements.txt`:
  - `colorama`
  - `pyyaml`
  - `sqlalchemy`
  - `watchdog`

## Installation

Using `uv`:

```bash
uv sync
```

Or using `pip`:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS/WSL: source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run WatchTower via `main.py` (or `uv run main.py`):

### 1. Create an Initial Baseline

```bash
python main.py --init
```

Creates the initial scan snapshot in `watchtower.db` using the paths (and Windows Registry keys, if on Windows) configured in `config.yaml`.

### 2. Run an Integrity Scan

```bash
python main.py --scan
```

Compares the current state against the latest saved scan, logs detected changes, and saves the new snapshot.

Export findings to a timestamped JSON report in `reports/`:

```bash
python main.py --scan --json
```

### 3. Real-Time Watch Mode

```bash
python main.py --watch
```

Monitors configured directories in real time and logs filesystem events as warnings. Press `Ctrl+C` to stop.

### 4. Override Target Paths via CLI

You can pass one or more positional paths to override `monitor.paths` in `config.yaml`:

```bash
python main.py --init /path/to/dir
python main.py --scan /path/to/dir --json
python main.py --watch /path/to/dir
```

## Configuration

Settings are defined in `config.yaml` (merged with defaults in `utils/config_loader.py`):

- **`monitor.paths`**: List of target paths with `path`, `recursive`, and `severity` (`critical` or `normal`). Environment variables (e.g. `%SystemRoot%`) and `~` are expanded. Non-existent paths are skipped with a warning.
- **`windows`**:
  - `scan_alternate_data_streams`: Enables/disables NTFS ADS scanning on Windows.
  - `registry_keys`: List of Windows Registry keys to snapshot and compare.
- **`ignore`**:
  - `patterns`: Glob patterns (e.g. `*.log`, `*.tmp`, `__pycache__`, `*.pyc`) to exclude.
  - `hidden_files`: Whether to ignore dot-prefixed hidden files/directories.
- **`hashing`**:
  - `algorithm`: Hash algorithm passed to `hashlib` (default: `sha256`).
- **`alerts`**:
  - `console`: Enable/disable console logging.
  - `log_file`: Enable/disable rotating file logging (`watchtower.log`).
  - `log_level`: Logging level (e.g. `INFO`, `WARNING`, `ERROR`).
- **`database`**:
  - `url`: SQLAlchemy database URL (default: `sqlite:///watchtower.db`).
- **`performance`**:
  - `follow_symlinks`: Whether directory traversal follows symbolic links.

## Project Structure

```text
FIM-watchtower/
├── main.py                 # CLI entrypoint (--init, --scan, --watch, --json)
├── config.yaml             # Runtime configuration
├── pyproject.toml          # Project metadata and dependencies
├── requirements.txt        # Pinned pip dependencies
├── core/
│   ├── comparator.py       # Snapshot diffing and severity classification
│   ├── hashing.py          # Chunked file hashing and constant-time verification
│   ├── scanner.py          # Directory walker and metadata collector
│   └── windows.py          # Windows attributes, NTFS ADS, and Registry monitoring
├── realtime/
│   └── watcher.py          # Real-time watchdog observer
├── storage/
│   └── database.py         # SQLAlchemy models and snapshot persistence
└── utils/
    ├── config_loader.py    # YAML config loader and defaults
    ├── logger.py           # Colorized console and rotating file logger
    └── report.py           # JSON report exporter
```

## Outputs

- **Database**: `watchtower.db` (SQLite database storing `scans`, `files`, and `registry_records` tables)
- **Logs**: `watchtower.log` (rotating log file, 5 MB max with 3 backups)
- **Reports**: `reports/watchtower_report_YYYYMMDD_HHMMSS.json` (generated when `--json` is passed with `--scan`)
