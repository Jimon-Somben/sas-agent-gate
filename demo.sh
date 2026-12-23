#!/usr/bin/env bash
# One-command demo for the SAS prototype.
set -euo pipefail
cd "$(dirname "$0")"
python3 sas.py demo
