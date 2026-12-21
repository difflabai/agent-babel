#!/bin/sh
# Proposed private operator installation ONLY, never a public endpoint.
set -eu
case "${1-}" in mikkel@pop-os|work@pop-os) ;; *) exit 64;; esac
[ "$#" -eq 1 ] || exit 64
cd /srv/agent-babel
exec runuser -u agent-babel -- env \
  PYTHONPATH=/srv/agent-babel BABEL_DB=/var/lib/agent-babel/bridge.sqlite3 \
  BABEL_TRUSTED_ACCOUNTS_FILE=/etc/agent-babel/trusted-accounts.json \
  /srv/agent-babel/venv/bin/python -m babel trusted-session \
  --accounts-file /etc/agent-babel/trusted-accounts.json \
  --policy-file /etc/agent-babel/agents.json --peer "$1"
