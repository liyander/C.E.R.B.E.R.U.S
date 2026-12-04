#!/usr/bin/env bash
# Update a Linux install of CERBERUS from git and restart it.
# Usage (on the server):  cd ~/cerberus && ./deploy.sh
# data/ and .venv/ are git-ignored, so a pull never touches the database, keys or saved settings.
set -euo pipefail
cd "$(dirname "$0")"

before=$(git rev-parse HEAD)
git pull --ff-only
after=$(git rev-parse HEAD)

if [ "$before" = "$after" ]; then
    echo "Already up to date ($(git log -1 --format='%h %s'))."
    exit 0
fi

echo "Updated $(git rev-parse --short "$before") -> $(git rev-parse --short "$after"):"
git log --format='  %h %s' "$before..$after"

[ -x .venv/bin/python ] || python3 -m venv .venv
if ! git diff --quiet "$before" "$after" -- backend/requirements.txt || [ ! -f .venv/.installed ]; then
    echo "Installing dependencies..."
    .venv/bin/pip install -q --disable-pip-version-check -r backend/requirements.txt
    touch .venv/.installed
fi

sudo systemctl restart cerberus
for _ in $(seq 1 20); do
    if curl -fs -o /dev/null http://127.0.0.1:1818/api/v1/auth/state; then
        echo "CERBERUS is up."
        exit 0
    fi
    sleep 1
done
echo "CERBERUS did not answer after restart. Check: journalctl -u cerberus -n 50" >&2
exit 1
