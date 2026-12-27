#!/bin/bash
# Operator-only entry point. Request stdin contains a digest, never a raw token.
set -euo pipefail
umask 077
exec 9>/run/agent-babel-enrollment.lock
flock 9
exec 8>>/etc/agent-babel/agents.json.lock
flock 8
pending=$(mktemp -d /var/lib/agent-babel/enroll.XXXXXXXX)
cleanup() { rm -rf "$pending"; }
trap cleanup EXIT
# Bound the input before Python parses it. No request content is logged.
head -c 4097 > "$pending/request.json"
[ "$(stat -c %s "$pending/request.json")" -le 4096 ]
chown -R agent-babel:agent-babel "$pending"
cd /srv/agent-babel
run_enrollment() {
    # Keep the lifecycle marker across runuser/env; legacy Python also checks
    # the pinned file and durable lease table when an environment is missing.
    local trusted_file="${BABEL_TRUSTED_ACCOUNTS_FILE:-/etc/agent-babel/trusted-accounts.json}"
    local -a lease_env=()
    if [ -n "${BABEL_TRUSTED_ACCOUNTS_FILE:-}" ] || [ -e "$trusted_file" ]; then
        lease_env=("BABEL_TRUSTED_ACCOUNTS_FILE=$trusted_file")
    fi
    runuser -u agent-babel -- env PYTHONPATH=/srv/agent-babel "${lease_env[@]}" /srv/agent-babel/venv/bin/python /usr/local/lib/agent-babel/enroll-worker.py --request "$pending/request.json" "$@"
}
state=$(run_enrollment --validate)
if [ "$state" = existing ]; then
    run_enrollment
    exit 0
fi
systemctl start agent-babel-backup
rollback=$(mktemp -d /root/agent-babel-pre-worker.XXXXXXXX)
rollback_ready=0
recover() {
    systemctl stop agent-babel-worker agent-babel-gateway agent-babel-operator
    if [ "$rollback_ready" = 1 ]; then
        cp -a "$rollback/agents.json" /etc/agent-babel/agents.json
        rm -f /var/lib/agent-babel/bridge.sqlite3-wal /var/lib/agent-babel/bridge.sqlite3-shm
        install -o agent-babel -g agent-babel -m 600 "$rollback/bridge.sqlite3" /var/lib/agent-babel/bridge.sqlite3
    fi
    systemctl start agent-babel-gateway agent-babel-operator agent-babel-worker agent-babel-healthcheck.timer agent-babel-backup.timer
    cleanup
}
trap recover EXIT
systemctl stop agent-babel-healthcheck.timer agent-babel-backup.timer
systemctl stop agent-babel-worker agent-babel-gateway agent-babel-operator
cp -a /etc/agent-babel/agents.json "$rollback/agents.json"
python3 - "$rollback/bridge.sqlite3" <<'BACKUP'
import sqlite3,sys,os
source=sqlite3.connect('/var/lib/agent-babel/bridge.sqlite3');target=sqlite3.connect(sys.argv[1])
source.backup(target);target.close();source.close();os.chmod(sys.argv[1],0o600)
BACKUP
rollback_ready=1
run_enrollment > "$pending/result.json"
install -o root -g agent-babel -m 640 "$pending/policy.json" /etc/agent-babel/agents.json.new
mv /etc/agent-babel/agents.json.new /etc/agent-babel/agents.json
systemctl start agent-babel-gateway agent-babel-operator agent-babel-worker agent-babel-healthcheck.timer agent-babel-backup.timer
systemctl is-active --quiet agent-babel-gateway agent-babel-operator agent-babel-worker
cat "$pending/result.json"
trap cleanup EXIT
