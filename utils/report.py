import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any


def export_json_report(results: Dict[str, Any], output_dir: str = "reports") -> Path:
    Path(output_dir).mkdir(exist_ok=True)

    filename = f"watchtower_report_{datetime.utcnow().isoformat()}.json"
    filepath = Path(output_dir) / filename

    with filepath.open("w") as f:
        json.dump(results, f, indent=4)

    return filepath
