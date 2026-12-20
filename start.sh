#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    "${PYTHON:-python3.12}" -m venv .venv
fi
exec .venv/bin/python bootstrap.py "$@"
