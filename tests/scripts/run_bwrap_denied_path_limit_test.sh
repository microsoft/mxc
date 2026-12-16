#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
LXC_EXEC="${LXC_EXEC:-$REPO_DIR/src/target/release/lxc-exec}"

python3 - "$LXC_EXEC" "$REPO_DIR/tests/configs/bubblewrap_denied_path_limit.template.json" <<'PY'
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

template = Path(sys.argv[2]).read_text()
for denied_count, should_run in ((950, True), (1050, False)):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        root.chmod(0o777)
        denied_paths = []
        for index in range(denied_count):
            path = root / f"denied-{index}"
            path.write_text("denied")
            denied_paths.append(str(path))
        marker = root / "workload.started"
        config = json.loads(template)
        config["filesystem"]["deniedPaths"] = denied_paths
        config["filesystem"]["readwritePaths"] = [str(root)]
        config["process"]["commandLine"] = f"printf WORKLOAD_STARTED > {shlex.quote(str(marker))}"
        config_file = root / "config.json"
        config_file.write_text(json.dumps(config))
        result = subprocess.run(
            [sys.argv[1], str(config_file)],
            capture_output=True,
            text=True,
            timeout=30,
        )

        output = result.stdout + result.stderr
        if should_run:
            assert result.returncode == 0, f"The {denied_count}-path workload failed:\n{output}"
            assert marker.read_text() == "WORKLOAD_STARTED", output
            print(f"PASS: Bubblewrap executes the workload with {denied_count} existing denied paths.")
        else:
            assert result.returncode != 0, f"MXC accepted {denied_count} denied paths:\n{output}"
            assert not marker.exists(), f"MXC ran the {denied_count}-path workload:\n{output}"
            error = json.loads(output)["error"]
            assert error["code"] == "policy_validation", output
            assert all(text in error["message"] for text in ("Bubblewrap", str(denied_count), "1000")), output
            print(f"PASS: Bubblewrap rejects {denied_count} existing denied paths before launch.")
PY
