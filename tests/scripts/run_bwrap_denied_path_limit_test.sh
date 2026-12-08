#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
LXC_EXEC="${LXC_EXEC:-$REPO_DIR/src/target/release/lxc-exec}"

python3 - "$LXC_EXEC" "$REPO_DIR/tests/configs/bubblewrap_denied_path_limit.template.json" <<'PY'
import json
from pathlib import Path
import subprocess
import sys
import tempfile

denied_paths = []
for index in range(1, 1001):
    denied_paths.append(f"/Hello file {index}.txt")
    denied_paths.append(f"/Hello folder {index}/")

template = Path(sys.argv[2]).read_text()
config = template.replace('["$AddFilesHere$"]', json.dumps(denied_paths))
assert json.loads(config)["filesystem"]["deniedPaths"] == denied_paths, \
    "The template did not receive the 2000 generated denied paths"

with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as config_file:
    config_file.write(config)
    config_file.flush()
    result = subprocess.run(
        [sys.argv[1], config_file.name],
        capture_output=True,
        text=True,
        timeout=30,
    )

output = result.stdout + result.stderr
assert result.returncode != 0, f"MXC accepted 2000 denied paths:\n{output}"
assert "WORKLOAD_STARTED" not in result.stdout.splitlines(), output
error = json.loads(output)["error"]
assert error["code"] == "policy_validation", output
assert all(text in error["message"] for text in ("Bubblewrap", "2000", "1000")), output
print("PASS: Bubblewrap rejects 2000 nonexistent denied file and folder paths before launch.")
PY
