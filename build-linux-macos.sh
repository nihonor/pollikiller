#!/usr/bin/env bash
# Builds a program that runs without Python installed.
#   Linux:  dist/RepoMalwareScanner            (single file)
#   macOS:  dist/RepoMalwareScanner.app        (and dist/RepoMalwareScanner-macos.zip to share)
# Run it on the kind of computer you are building for:  bash build-linux-macos.sh
set -euo pipefail
cd "$(dirname "$0")"

PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || { echo "python3 was not found. Install Python 3.8 or newer first."; exit 1; }

if ! "$PY" -c "import tkinter" 2>/dev/null; then
  echo "This Python has no Tk window toolkit, which the app needs."
  echo "  Debian/Ubuntu:  sudo apt install python3-tk python3-venv"
  echo "  Fedora:         sudo dnf install python3-tkinter"
  echo "  macOS:          install Python from python.org, or: brew install python-tk"
  exit 1
fi

[ -d .build-venv ] || "$PY" -m venv .build-venv
# shellcheck disable=SC1091
source .build-venv/bin/activate
python -m pip install --quiet --upgrade pip
python -m pip install --quiet "pyinstaller>=6.9" certifi

if [ "$(uname)" = "Darwin" ]; then
  pyinstaller --noconfirm --clean --windowed --name RepoMalwareScanner repo-malware-scanner.py
  (cd dist && rm -f RepoMalwareScanner-macos.zip && ditto -c -k --keepParent RepoMalwareScanner.app RepoMalwareScanner-macos.zip)
  echo
  echo "Built: $(pwd)/dist/RepoMalwareScanner.app"
  echo "Share: $(pwd)/dist/RepoMalwareScanner-macos.zip"
else
  pyinstaller --noconfirm --clean --onefile --windowed --name RepoMalwareScanner repo-malware-scanner.py
  echo
  echo "Built: $(pwd)/dist/RepoMalwareScanner"
fi
