#!/usr/bin/env bash
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

sync_repo() {
  if [ ! -d .git ] || ! command -v git >/dev/null 2>&1; then
    warn "Not a git worktree, skipping git pull"
    return
  fi
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes or a diverged branch). Resolve it manually; continuing with the current code."
  fi
}

update_docker() {
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    die "docker with the compose plugin was not found. Run ./install.sh first."
  fi
  [ -f .env ] || die ".env not found. Run ./install.sh first."

  local tag
  tag="$(ask 'Image tag (Enter to keep the value from .env)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^STREETZ_TAG=' .env; then
      sed -i.bak "s|^STREETZ_TAG=.*|STREETZ_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nSTREETZ_TAG=%s\n' "$tag" >> .env
    fi
    ok "STREETZ_TAG set to ${tag}"
  fi

  info "Pulling the new image (streetz only)..."
  docker compose pull streetz
  info "Recreating the container (the schema is migrated on startup)..."
  docker compose up -d streetz
  ok "Updated. Open http://127.0.0.1:8787"
  info "Logs: docker compose logs -f streetz"
  info "Remove old images (optional): docker image prune -f"
}

update_local() {
  command -v go >/dev/null 2>&1 || die "Go 1.26 or newer is required: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found. Use ./install.sh for a first deployment."
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding the frontend..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the binary with the embedded frontend..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o streetz ./cmd/streetz
  else
    warn "npm not found: building the backend without the embedded frontend (run 'npm run dev' in web/ for the UI)"
    CGO_ENABLED=0 go build -o streetz ./cmd/streetz
  fi
  ok "Built ./streetz"
  warn "Restart the running streetz process to apply the update (the schema is migrated on startup)."
}

echo "=============================="
echo "  Streetz update"
echo "  1) Docker (pull the new image and recreate)"
echo "  2) Local build (recompile with Go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "Invalid choice" ;;
esac
