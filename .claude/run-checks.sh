#!/usr/bin/env bash
# NOVA-OS check entry point: demo smoke test + full pytest suite.
set -euo pipefail
cd "$(dirname "$0")/.."

uv run python examples/demo.py > /dev/null
echo "demo: OK"

uv run --extra dev pytest -q
echo "pytest: OK"
