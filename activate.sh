#!/bin/bash
# Activate CTF Toolkit environment
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
    source "$SCRIPT_DIR/venv/Scripts/activate"
else
    source "$SCRIPT_DIR/venv/bin/activate"
fi

export PATH="$SCRIPT_DIR:$PATH"
echo "CTF Toolkit environment activated"
echo "Run 'python ctf.py' to start"
