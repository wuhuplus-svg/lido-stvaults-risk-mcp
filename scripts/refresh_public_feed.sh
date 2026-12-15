#!/usr/bin/env bash
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
cd "$(dirname "$0")/.."
.venv/bin/lido-stvaults-risk-mcp --refresh --charts --feed > /dev/null
.venv/bin/pytest -q
git add data/live_snapshot.json data/ipfs_history_cache.json assets/*.svg docs/feed.json docs/index.html docs/assets/*.svg
git diff --staged --quiet || (
  git commit -m "chore(feed): refresh live Mainnet stVaults & exit-risk snapshot"
  git push origin main
)
