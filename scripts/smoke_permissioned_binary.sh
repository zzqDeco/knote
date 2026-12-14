#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN=""
TIMEOUT="180"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      BIN="$2"
      shift 2
      ;;
    --timeout)
      TIMEOUT="$2"
      shift 2
      ;;
    *)
      echo "usage: $0 [--bin <path>] [--timeout <seconds>]" >&2
      exit 2
      ;;
  esac
done

cd "${ROOT}"
if [[ -n "${BIN}" ]]; then
  BIN="$(cd "$(dirname "${BIN}")" && pwd)/$(basename "${BIN}")"
  export KNOTE_ACCEPTANCE_BIN="${BIN}"
fi

exec go test -v -count=1 -timeout "${TIMEOUT}s" ./tests/acceptance/...
