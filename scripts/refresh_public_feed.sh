#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"

# macOS-compatible atomic lockdir with stale-PID recovery
LOCK_DIR="$REPO_DIR/.refresh_public_feed.lock"
cleanup() {
  rm -rf "$LOCK_DIR"
}
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  OLD_PID="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  if [[ -n "$OLD_PID" ]] && kill -0 "$OLD_PID" 2>/dev/null; then
    echo "refresh_public_feed.sh already running (PID $OLD_PID); skipping." >&2
    exit 0
  fi
  rm -rf "$LOCK_DIR"
  mkdir "$LOCK_DIR"
fi
echo "$$" > "$LOCK_DIR/pid"
trap cleanup EXIT INT TERM

# Refuse to run automated pushes off non-main branches
CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
  echo "Refusing automated feed refresh on branch '$CURRENT_BRANCH' (expected 'main')." >&2
  exit 1
fi

# Refresh live snapshot, 4 SVGs, docs/feed.json, docs/index.html & verify test suite
.venv/bin/python -m lido_stvaults_risk_mcp.server --refresh --charts --feed > /dev/null
.venv/bin/pytest -q

# Stage ONLY generated public feed artifacts (never sweep unrelated staged edits)
FEED_PATHS=(
  data/live_snapshot.json
  data/ipfs_history_cache.json
  assets
  docs
)
git add -- "${FEED_PATHS[@]}"

if git diff --staged --quiet -- "${FEED_PATHS[@]}"; then
  exit 0
fi

# Explicit wuhuplus-svg authentication (falls back to ambient GH_TOKEN in CI)
if [[ -z "${GH_TOKEN:-}" ]]; then
  if [[ -x /opt/homebrew/bin/gh ]]; then
    GH_TOKEN="$(/opt/homebrew/bin/gh auth token --user wuhuplus-svg 2>/dev/null || true)"
  elif command -v gh >/dev/null 2>&1; then
    GH_TOKEN="$(gh auth token --user wuhuplus-svg 2>/dev/null || true)"
  fi
fi

GIT_AUTH_ENV=()
if [[ -n "${GH_TOKEN:-}" ]]; then
  ASKPASS="$LOCK_DIR/git_askpass.sh"
  cat > "$ASKPASS" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *Password*) printf '%s\n' "${GH_TOKEN}" ;;
  *) printf '\n' ;;
esac
EOF
  chmod 700 "$ASKPASS"
  export GH_TOKEN
  GIT_AUTH_ENV=(GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0)
fi

git -c commit.gpgsign=false commit --only -m "chore(feed): refresh live Mainnet stVaults & exit-risk snapshot" -- "${FEED_PATHS[@]}"
env "${GIT_AUTH_ENV[@]}" git pull --rebase --autostash origin main
env "${GIT_AUTH_ENV[@]}" git push origin main
