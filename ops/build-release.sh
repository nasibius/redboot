#!/bin/bash
# Installed manually by the operator. systemd runs this as a sandboxed build user.
set -euo pipefail
export HOME="$PWD" GIT_TERMINAL_PROMPT=0 PIP_DISABLE_PIP_VERSION_CHECK=1
umask 022
git init -q .source
git -C .source fetch --quiet --no-tags --depth=1 "$1" refs/heads/main
test "$(git -C .source rev-parse FETCH_HEAD)" = "$2"
git -C .source archive FETCH_HEAD | tar -xf -
test ! -e .env
test ! -e subscribers.db
python3 -m venv .venv
.venv/bin/python -m pip install --no-cache-dir -q -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -m unittest discover
printf '%s\n' "$2" > REVISION
