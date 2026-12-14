import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def export_json_report(results: dict[str, Any], output_dir: str = "reports") -> Path:
    Path(output_dir).mkdir(exist_ok=True)

    filename = f"watchtower_report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
    filepath = Path(output_dir) / filename

    with filepath.open("w") as f:
        json.dump(results, f, indent=4)

    return filepath
