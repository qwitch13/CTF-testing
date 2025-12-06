#!/bin/bash

# CTF Helper Setup Script
# Sets up the environment and dependencies

set -e

echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║           CTF Helper - Setup Script                           ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""

# Check Python version
echo "[*] Checking Python version..."
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version 2>&1 | cut -d" " -f2 | cut -d"." -f1,2)
    echo "    Found Python $PYTHON_VERSION"

    # Check if version is 3.9+
    if [[ $(echo "$PYTHON_VERSION >= 3.9" | bc -l) -eq 0 ]]; then
        echo "[!] Warning: Python 3.9+ is recommended. You have $PYTHON_VERSION"
    fi
else
    echo "[!] Python 3 not found. Please install Python 3.9+"
    exit 1
fi

# Create virtual environment
echo ""
echo "[*] Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "    Created venv/"
else
    echo "    venv/ already exists"
fi

# Activate virtual environment
echo ""
echo "[*] Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo ""
echo "[*] Installing Python dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# Create necessary directories
echo ""
echo "[*] Creating directories..."
mkdir -p logs sessions results

# Set up environment file
echo ""
if [ ! -f ".env" ]; then
    echo "[*] Creating .env from template..."
    cp .env.example .env
    echo "    Created .env - Please edit with your API keys"
else
    echo "[*] .env already exists"
fi

# Check for optional tools
echo ""
echo "[*] Checking for optional security tools..."

check_tool() {
    if command -v $1 &> /dev/null; then
        echo "    [+] $1 found"
        return 0
    else
        echo "    [-] $1 not found (optional)"
        return 1
    fi
}

check_tool nmap
check_tool gobuster
check_tool sqlmap
check_tool john
check_tool hashcat
check_tool binwalk
check_tool exiftool
check_tool steghide
check_tool zsteg
check_tool ffuf

# Check for ollama (local AI)
echo ""
echo "[*] Checking for local AI (ollama)..."
if command -v ollama &> /dev/null; then
    echo "    [+] ollama found"
    echo "    Checking for models..."
    if ollama list 2>/dev/null | grep -q "llama"; then
        echo "    [+] llama model available"
    else
        echo "    [-] No llama model found"
        echo "        Run: ollama pull llama3.2"
    fi
else
    echo "    [-] ollama not found"
    echo "        Install from: https://ollama.ai"
fi

# Check for SageMath
echo ""
echo "[*] Checking for SageMath (advanced crypto)..."
SAGE_FOUND=0
for sage_path in sage sagemath /usr/bin/sage /opt/homebrew/bin/sage "/Applications/SageMath.app/Contents/Resources/sage/sage"; do
    if command -v $sage_path &> /dev/null 2>&1; then
        SAGE_VERSION=$($sage_path --version 2>&1 | head -1)
        echo "    [+] SageMath found: $SAGE_VERSION"
        SAGE_FOUND=1
        break
    fi
done

if [ $SAGE_FOUND -eq 0 ]; then
    echo "    [-] SageMath not found (optional but recommended for crypto)"
    echo "        macOS:  brew install --cask sage"
    echo "        Ubuntu: sudo apt install sagemath"
    echo "        Other:  https://www.sagemath.org/download.html"
fi

# Make main script executable
echo ""
echo "[*] Setting permissions..."
chmod +x src/ctf_helper.py

# Final instructions
echo ""
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║                    Setup Complete!                            ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""
echo "Next steps:"
echo ""
echo "1. Edit .env with your API keys:"
echo "   nano .env"
echo ""
echo "2. Activate the virtual environment:"
echo "   source venv/bin/activate"
echo ""
echo "3. Run CTF Helper:"
echo "   python src/ctf_helper.py"
echo ""
echo "Or use CLI mode:"
echo "   python src/ctf_helper.py scan http://target.com"
echo "   python src/ctf_helper.py analyze suspicious_file.png"
echo "   python src/ctf_helper.py decode 'SGVsbG8gV29ybGQ='"
echo "   python src/ctf_helper.py ask 'How do I exploit SQL injection?'"
echo ""
echo "SageMath crypto attacks:"
echo "   python src/ctf_helper.py sage-check"
echo "   python src/ctf_helper.py sage rsa_factor --n 12345678901234567890"
echo "   python src/ctf_helper.py sage rsa_wiener --n <modulus> --e <exponent>"
echo ""
echo "For help:"
echo "   python src/ctf_helper.py --help"
echo ""
