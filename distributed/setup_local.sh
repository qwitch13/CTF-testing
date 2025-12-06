#!/bin/bash

# Distributed CTF Cracker - Local Setup Script
# Sets up the distributed system for local testing

set -e

echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║     Distributed CTF Cracker - Local Setup                     ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Create virtual environment
echo "[*] Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "    Created venv/"
else
    echo "    venv/ already exists"
fi

# Activate
echo "[*] Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "[*] Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# Try to install gmpy2 (optional but recommended)
echo "[*] Installing gmpy2 (optional, for faster math)..."
pip install gmpy2 || echo "    gmpy2 installation failed - will use pure Python (slower)"

# Create directories
echo "[*] Creating directories..."
mkdir -p logs checkpoints

# Generate example config
echo "[*] Generating example configuration..."
cat > cluster_config.yaml << 'EOF'
# Distributed CTF Cracker - Local Test Configuration

network:
  coordinator_host: "127.0.0.1"
  coordinator_port: 5555
  heartbeat_interval: 5
  task_timeout: 3600
  use_tls: false

task:
  max_retries: 3
  chunk_size: 1000000
  checkpoint_interval: 60

nodes:
  - node_id: "coordinator"
    host: "127.0.0.1"
    port: 5555
    cores: 4
    role: "coordinator"

  - node_id: "worker-1"
    host: "127.0.0.1"
    port: 5560
    cores: 4
    role: "worker"

log_dir: "logs"
checkpoint_dir: "checkpoints"
EOF

echo ""
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║                    Setup Complete!                            ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""
echo "To test locally:"
echo ""
echo "1. Start coordinator (in terminal 1):"
echo "   source venv/bin/activate"
echo "   python coordinator.py"
echo ""
echo "2. Start worker (in terminal 2):"
echo "   source venv/bin/activate"
echo "   python worker.py --coordinator 127.0.0.1:5555"
echo ""
echo "3. Submit a task (in terminal 3):"
echo "   source venv/bin/activate"
echo "   python cli.py factor --coordinator 127.0.0.1:5555 1522605027922533360535618378132637429718068114961380688657908494580122963258952897654000350692006139"
echo ""
echo "For remote deployment, see: deploy.sh"
echo ""
