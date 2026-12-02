#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v nmap >/dev/null; then
  echo 'Nmap missing. On Kali: sudo apt install nmap python3-venv'
fi
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
printf '\nReady. Start with: .venv/bin/python run.py\nOpen http://127.0.0.1:5000\n'
