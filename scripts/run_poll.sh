#!/usr/bin/env bash
# Wrapper for cron: activates venv and runs the sync (last 5 minutes of audit logs).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

if [[ ! -f .env ]]; then
  echo "ERROR: .env not found in ${PROJECT_DIR}. Copy .env.example to .env and configure." >&2
  exit 1
fi

if [[ ! -x .venv/bin/python ]]; then
  echo "ERROR: .venv not found. Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

exec .venv/bin/python manageengine_audit_to_coralogix.py
