#!/bin/sh
set -u

cd "$(dirname "$0")" || exit 1

if [ -f /.dockerenv ] && ! grep -q "api.pdtm.sh" /etc/hosts 2>/dev/null; then
	printf '\n0.0.0.0 api.pdtm.sh\n' >> /etc/hosts 2>/dev/null || true
fi

BIN=./streetz
[ -x "$BIN" ] || { echo "[streetz] executable not found: $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[streetz] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[streetz] exited normally"
			exit 0
			;;
		"$RESTART_CODE")
			echo "[streetz] restart requested (applying update)..."
			delay=1
			;;
		*)
			echo "[streetz] exited with code $code, restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
