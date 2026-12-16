#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
LXC_EXEC="${LXC_EXEC:-$REPO_DIR/src/target/release/lxc-exec}"

python3 - "$LXC_EXEC" "$REPO_DIR/src/mxc-sdk/tests/fixtures/bubblewrap" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

for case, should_run in (("under", True), ("over", False)):
    config = Path(sys.argv[2]) / f"argument_limit_{case}.json"
    result = subprocess.run(
        [sys.argv[1], str(config)],
        capture_output=True,
        text=True,
        timeout=30,
    )

    output = result.stdout + result.stderr
    if should_run:
        assert result.returncode == 0, f"MXC rejected the under-limit configuration:\n{output}"
        print("PASS: The under-limit Bubblewrap call succeeds.")
    else:
        assert result.returncode != 0, f"MXC accepted the over-limit configuration:\n{output}"
        errors = []
        for line in result.stderr.split("\n"):
            if line.strip():
                message = json.loads(line)
                if "error" in message:
                    errors.append(message["error"])
        assert errors, output
        assert all(error["code"] == "policy_validation" for error in errors), output
        print("PASS: The over-limit Bubblewrap call returns a policy error.")
PY
