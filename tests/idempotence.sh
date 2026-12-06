#!/usr/bin/env bash
# Runs the full playbook and fails if any task changed something (or failed).
# On servers that are already configured, a correct playbook changes nothing.
#   tests/idempotence.sh [ansible-playbook options, e.g. --limit web1]
set -euo pipefail
cd "$(dirname "$0")/.."

log=$(mktemp)
trap 'rm -f "$log"' EXIT

rc=0
ansible-playbook playbooks/site.yml "$@" >"$log" 2>&1 || rc=$?
sed -n '/^PLAY RECAP/,/^$/p' "$log"

if ((rc != 0)); then
  echo "FAIL: the playbook itself failed (exit $rc)"
  grep -A6 -E '^(fatal|failed):' "$log" | head -40
  exit 1
fi
if grep -qE '^\S+ +: .*changed=[1-9]' "$log"; then
  echo "FAIL: not idempotent. Tasks that changed something:"
  awk '/^TASK \[/ { task = $0 } /^changed:/ { print "  " $2 " " task }' "$log" | sort -u
  exit 1
fi
echo "OK: idempotent, the run changed nothing"
