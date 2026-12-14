#!/usr/bin/env bash
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand() { head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

ensure_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "Found docker and docker compose"
    return
  fi
  die "docker with the compose plugin is required. Install it from https://docs.docker.com/get-docker/ and re-run this script."
}

install_docker() {
  ensure_docker
  umask 077
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres password (Enter for a random one)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (leave empty to configure in the UI)' '')"
    sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${pw}|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${key}|" .env
    rm -f .env.bak
    ok "Wrote .env (POSTGRES_PASSWORD set)"
  else
    info "Using the existing .env"
  fi
  info "Pulling images and starting..."
  docker compose pull
  docker compose up -d
  ok "Started. Open http://127.0.0.1:8787"
  info "Logs: docker compose logs -f streetz"
}

install_local() {
  echo "Database:"
  echo "  1) Use an existing PostgreSQL server"
  echo "  2) Start PostgreSQL with Docker (requires docker)"
  case "$(ask 'Choose' 1)" in
    2)
      ensure_docker
      local pw
      pw="$(ask 'Postgres password (Enter for a random one)' "$(rand)")"
      docker run -d --name streetz-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=streetz -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=streetz \
        -v streetz-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=streetz DB_PASS="$pw" DB_NAME=streetz DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' streetz)"
      DB_PASS="$(ask 'Password' '')"
      DB_NAME="$(ask 'Database name' streetz)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok "Wrote config.json"

  command -v go >/dev/null 2>&1 || die "Go 1.26 or newer is required: https://go.dev/dl/"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Building the frontend..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Compiling the binary with the embedded frontend..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o streetz ./cmd/streetz
  else
    warn "npm not found: building the backend without the embedded frontend (run 'npm run dev' in web/ for the UI)"
    CGO_ENABLED=0 go build -o streetz ./cmd/streetz
  fi
  ok "Built ./streetz"

  info "Starting (Ctrl-C to stop)..."
  ./streetz
}

echo "=============================="
echo "  Streetz install"
echo "  1) Docker (everything)"
echo "  2) Local build (Go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid choice" ;;
esac
