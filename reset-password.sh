#!/usr/bin/env bash
set -euo pipefail

PASS_KEY="auth.password_hash"
BCRYPT_COST=10

MODE=""
DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
CONTAINER=""
EXEC_KIND=""
NEWPASS=""
ASSUME_YES=0

die() { echo "Error: $*" >&2; exit 1; }
info() { echo "- $*" >&2; }

usage() {
  cat <<'EOF'
Streetz administrator password reset

The login username is always Streetz. The password is stored as a bcrypt hash in
the "settings" table under the key auth.password_hash. This script connects to
the database, generates the hash with pgcrypto and writes it back, which is
compatible with the bcrypt check in the backend.

Modes:
  local (default)  Connect with psql from this machine. Connection details are
                   taken from (highest priority first): command-line arguments,
                   --dsn or $STREETZ_PG_DSN, then the database section of config.json.
  docker           Run psql inside the postgres container through
                   "docker compose exec" (or "docker exec").

Usage:
  ./reset-password.sh                          Local, read config.json/env, prompt for the new password
  ./reset-password.sh -p 'NewPass!'            Local, set the password from the argument
  ./reset-password.sh --dsn postgres://u:p@h:5432/streetz
  ./reset-password.sh -H 127.0.0.1 -P 5433 -U streetz -W pass -d streetz
  ./reset-password.sh -m docker                Docker deployment (reads POSTGRES_* from .env)
  ./reset-password.sh -m docker -c postgres --exec docker

Options:
  -m, --mode local|docker     Deployment mode (default: auto-detect)
  --dsn DSN                   Full PostgreSQL connection string
  -H, --host HOST             Database host
  -P, --port PORT             Database port
  -U, --user USER             Database user
  -W, --db-password PASS      Database password
  -d, --dbname NAME           Database name
  --sslmode MODE              disable or require
  --config PATH               Path to config.json (default: ./config.json)
  -c, --container NAME        postgres service or container name (docker mode, default: postgres)
  --exec compose|docker       Exec method for docker mode (default: auto)
  -p, --new-password PASS     New administrator password
  -y, --yes                   Do not ask for confirmation
  -h, --help                  Show this help
EOF
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--mode)         MODE="${2:-}"; shift 2 ;;
    --dsn)             DSN="${2:-}"; shift 2 ;;
    -H|--host)         HOST="${2:-}"; shift 2 ;;
    -P|--port)         PORT="${2:-}"; shift 2 ;;
    -U|--user)         USER="${2:-}"; shift 2 ;;
    -W|--db-password)  DBPASS="${2:-}"; shift 2 ;;
    -d|--dbname)       DBNAME="${2:-}"; shift 2 ;;
    --sslmode)         SSLMODE="${2:-}"; shift 2 ;;
    --config)          CONFIG="${2:-}"; shift 2 ;;
    -c|--container)    CONTAINER="${2:-}"; shift 2 ;;
    --exec)            EXEC_KIND="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)          ASSUME_YES=1; shift ;;
    -h|--help)         usage ;;
    *) die "Unknown argument: $1 (see -h)" ;;
  esac
done

read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
if d.get("dsn"):
    print("DSN\t" + d["dsn"])
    sys.exit(0)
for k in ("host", "port", "user", "password", "dbname", "sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    local k v
    for k in host port user password dbname sslmode; do
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/.*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      [[ -n "$v" ]] && echo -e "${k^^}\t$v"
    done
  fi
}

apply_config_fields() {
  local line key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN$HOST$USER$DBNAME" || -n "${STREETZ_PG_DSN:-}" || -f "${CONFIG:-config.json}" ]]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
    MODE="docker"
  else
    MODE="local"
  fi
fi
info "Deployment mode: $MODE"

if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "New password (the username is always Streetz): " NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "The password must not be empty"
  read -r -s -p "Repeat to confirm: " NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "The passwords do not match"
fi
[[ -n "$NEWPASS" ]] || die "The password must not be empty"

export STREETZ_RESET_NEWPASS="$NEWPASS"

SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw STREETZ_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
INSERT INTO settings(key, value)
VALUES ('auth.token_version', gen_random_uuid()::text)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
)

if [[ "$MODE" == "local" ]]; then
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    [[ -n "${STREETZ_PG_DSN:-}" ]] && DSN="$STREETZ_PG_DSN"
  fi
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    cfg="${CONFIG:-config.json}"
    if [[ -f "$cfg" ]]; then
      info "Reading the database configuration from $cfg"
      apply_config_fields < <(read_config_json "$cfg")
    fi
  fi

  command -v psql >/dev/null 2>&1 || die "psql was not found (install postgresql-client or use -m docker)"

  declare -a PSQL_ARGS=()
  if [[ -n "$DSN" ]]; then
    PSQL_ARGS=("$DSN")
    target="$DSN"
  else
    [[ -n "$USER"   ]] || die "Database user missing (-U) or config.json/DSN invalid"
    [[ -n "$DBNAME" ]] || die "Database name missing (-d) or config.json/DSN invalid"
    HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
    PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
    [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
    [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
    target="$USER@$HOST:$PORT/$DBNAME"
  fi

  info "Target database: $target"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the Streetz password in this database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
    die "Write failed. If pgcrypto is missing or not permitted, use a role that can create extensions or run CREATE EXTENSION pgcrypto first."
  fi
else
  command -v docker >/dev/null 2>&1 || die "docker was not found"
  CONTAINER="${CONTAINER:-postgres}"

  if [[ -z "$EXEC_KIND" ]]; then
    if docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
      EXEC_KIND="compose"
    else
      EXEC_KIND="docker"
    fi
  fi

  if [[ -f .env ]]; then
    set -a; . ./.env; set +a
  fi
  DUSER="${USER:-${POSTGRES_USER:-streetz}}"
  DNAME="${DBNAME:-${POSTGRES_DB:-streetz}}"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  [[ -z "${PGPASSWORD:-}" && -n "${POSTGRES_PASSWORD:-}" ]] && export PGPASSWORD="$POSTGRES_PASSWORD"

  info "Target: psql -U $DUSER -d $DNAME inside container $CONTAINER (exec=$EXEC_KIND)"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the Streetz password in this container database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  declare -a EXEC_CMD
  if [[ "$EXEC_KIND" == "compose" ]]; then
    EXEC_CMD=(docker compose exec -T -e STREETZ_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  else
    EXEC_CMD=(docker exec -i -e STREETZ_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  fi

  if ! printf '%s\n' "$SQL" | "${EXEC_CMD[@]}" >/dev/null; then
    die "Write failed. Check the container name (-c), the database credentials (POSTGRES_* in .env) and that the role may use pgcrypto."
  fi
fi

unset STREETZ_RESET_NEWPASS
echo "Streetz administrator password reset. Log in as Streetz with the new password (no restart needed)."
