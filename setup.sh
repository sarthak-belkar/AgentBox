#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required but not installed." >&2
    exit 1
fi

# Ubuntu ships the venv module without ensurepip, so `python3 -m venv --help` is not a valid check.
if ! python3 -c "import venv, ensurepip" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        if [ "$(id -u)" -eq 0 ]; then
            apt-get update && apt-get install -y --no-install-recommends python3-venv
        else
            sudo apt-get update && sudo apt-get install -y --no-install-recommends python3-venv
        fi
    else
        echo "Error: python3 venv module is unavailable and apt-get was not found." >&2
        exit 1
    fi
fi

# Also rebuilds a partial .venv left behind by an earlier failed run.
if ! "${SCRIPT_DIR}/.venv/bin/python3" -m pip --version >/dev/null 2>&1; then
    python3 -m venv --clear "${SCRIPT_DIR}/.venv"
fi

"${SCRIPT_DIR}/.venv/bin/pip" install --no-input "PyYAML==6.0.5" "pytest==9.2.0"

if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker CLI is required but not installed." >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "Error: docker daemon is not accessible for the current user." >&2
    exit 1
fi

docker build -t agentbox-sandbox:v1 "${SCRIPT_DIR}"

echo "Setup complete: .venv provisioned and agentbox-sandbox:v1 built."
