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

for mode, options in (("execution", []), ("dry run", ["--dry-run"])):
    for case, should_succeed in (("under", True), ("over", False)):
        config = Path(sys.argv[2]) / f"argument_limit_{case}.json"
        result = subprocess.run(
            [sys.argv[1], *options, str(config)],
            capture_output=True,
            text=True,
            timeout=30,
        )

        output = result.stdout + result.stderr
        if should_succeed:
            assert result.returncode == 0, f"MXC rejected the under-limit {mode}:\n{output}"
            print(f"PASS: The under-limit Bubblewrap {mode} succeeds.")
        else:
            assert result.returncode != 0, f"MXC accepted the over-limit {mode}:\n{output}"
            errors = []
            for line in result.stderr.split("\n"):
                if line.strip():
                    message = json.loads(line)
                    if "error" in message:
                        errors.append(message["error"])
            assert errors, output
            assert all(error["code"] == "policy_validation" for error in errors), output
            print(f"PASS: The over-limit Bubblewrap {mode} returns a policy error.")
PY
