#!/usr/bin/env bash
# Overlays only src/Cargo.lock from GitHub PR $PR_NUMBER onto the trusted checkout.
set -euo pipefail

if [[ ! "$PR_NUMBER" =~ ^[0-9]+$ ]]; then
  echo "prNumber must contain only digits"
  exit 1
fi
git fetch origin "pull/$PR_NUMBER/head"
git checkout FETCH_HEAD -- src/Cargo.lock
echo "Overlaid Cargo.lock from PR #$PR_NUMBER"
