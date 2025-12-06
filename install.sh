#!/bin/bash
#
# CTF Toolkit Installation Script
# Tinfoil Hats - FH Campus Wien
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# Banner
echo -e "${CYAN}"
cat << 'EOF'
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ████████╗██╗███╗   ██╗███████╗ ██████╗ ██╗██╗               ║
║   ╚══██╔══╝██║████╗  ██║██╔════╝██╔═══██╗██║██║               ║
║      ██║   ██║██╔██╗ ██║█████╗  ██║   ██║██║██║               ║
║      ██║   ██║██║╚██╗██║██╔══╝  ██║   ██║██║██║               ║
║      ██║   ██║██║ ╚████║██║     ╚██████╔╝██║███████╗          ║
║      ╚═╝   ╚═╝╚═╝  ╚═══╝╚═╝      ╚═════╝ ╚═╝╚══════╝          ║
║                                                               ║
║              CTF Toolkit - Installation                       ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${GREEN}Installing CTF Toolkit...${NC}\n"

# =============================================================================
# Check Prerequisites
# =============================================================================

echo -e "${CYAN}[1/7] Checking prerequisites...${NC}"

# Check Python version
check_python() {
    if command -v python3 &> /dev/null; then
        PYTHON_CMD="python3"
    elif command -v python &> /dev/null; then
        PYTHON_CMD="python"
    else
        echo -e "${RED}Error: Python not found. Please install Python 3.8+${NC}"
        exit 1
    fi

    PYTHON_VERSION=$($PYTHON_CMD -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
    PYTHON_MAJOR=$($PYTHON_CMD -c 'import sys; print(sys.version_info.major)')
    PYTHON_MINOR=$($PYTHON_CMD -c 'import sys; print(sys.version_info.minor)')

    if [ "$PYTHON_MAJOR" -lt 3 ] || ([ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -lt 8 ]); then
        echo -e "${RED}Error: Python 3.8+ required (found $PYTHON_VERSION)${NC}"
        exit 1
    fi

    echo -e "  ${GREEN}✓${NC} Python $PYTHON_VERSION found"
}

check_python

# Check pip
if ! $PYTHON_CMD -m pip --version &> /dev/null; then
    echo -e "${RED}Error: pip not found. Please install pip${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓${NC} pip found"

# Check git (optional)
if command -v git &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} git found"
else
    echo -e "  ${YELLOW}!${NC} git not found (optional)"
fi

# =============================================================================
# Create Virtual Environment
# =============================================================================

echo -e "\n${CYAN}[2/7] Setting up virtual environment...${NC}"

VENV_DIR="$SCRIPT_DIR/venv"

if [ -d "$VENV_DIR" ]; then
    echo -e "  ${YELLOW}!${NC} Virtual environment already exists"
    read -p "  Recreate? (y/N) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        rm -rf "$VENV_DIR"
        $PYTHON_CMD -m venv "$VENV_DIR"
        echo -e "  ${GREEN}✓${NC} Virtual environment recreated"
    fi
else
    $PYTHON_CMD -m venv "$VENV_DIR"
    echo -e "  ${GREEN}✓${NC} Virtual environment created"
fi

# Activate virtual environment
if [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
    source "$VENV_DIR/Scripts/activate"
else
    source "$VENV_DIR/bin/activate"
fi

echo -e "  ${GREEN}✓${NC} Virtual environment activated"

# =============================================================================
# Install Dependencies
# =============================================================================

echo -e "\n${CYAN}[3/7] Installing Python dependencies...${NC}"

# Upgrade pip
pip install --upgrade pip --quiet

# Install main requirements
if [ -f "requirements.txt" ]; then
    echo -e "  Installing main requirements..."
    pip install -r requirements.txt --quiet
    echo -e "  ${GREEN}✓${NC} Main requirements installed"
else
    echo -e "  ${YELLOW}!${NC} requirements.txt not found"
fi

# Install distributed requirements if present
if [ -f "distributed/requirements.txt" ]; then
    echo -e "  Installing distributed requirements..."
    pip install -r distributed/requirements.txt --quiet 2>/dev/null || true
    echo -e "  ${GREEN}✓${NC} Distributed requirements installed"
fi

# =============================================================================
# Create Directory Structure
# =============================================================================

echo -e "\n${CYAN}[4/7] Creating directory structure...${NC}"

DIRS=(
    "logs"
    "sessions"
    "results"
    "writeups/null_ctf_2025"
    "writeups/p3rf3ctr00t_2025"
    "writeups/wannagame_2025"
    "whitepapers"
    "tools"
)

for dir in "${DIRS[@]}"; do
    mkdir -p "$SCRIPT_DIR/$dir"
done

echo -e "  ${GREEN}✓${NC} Directories created"

# =============================================================================
# Setup Configuration
# =============================================================================

echo -e "\n${CYAN}[5/7] Setting up configuration...${NC}"

# Copy .env.example to .env if not exists
ENV_FILE="$SCRIPT_DIR/.env"
CONFIGURE_AI=false

if [ ! -f "$ENV_FILE" ]; then
    # Create default .env
    cat > "$ENV_FILE" << 'ENVEOF'
# CTF Helper Environment Configuration

# AI Provider API Keys
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
GOOGLE_API_KEY=
PERPLEXITY_API_KEY=

# AI Configuration
PREFERRED_AI_PROVIDER=claude
USE_LOCAL_MODEL=true

# Crawler Settings
CRAWLER_MAX_DEPTH=3
CRAWLER_MAX_PAGES=100
CRAWLER_TIMEOUT=30

# Logging
LOG_DIR=logs
LOG_LEVEL=INFO
ENVEOF
    echo -e "  ${GREEN}✓${NC} Created .env file"
    CONFIGURE_AI=true
else
    echo -e "  ${GREEN}✓${NC} .env already exists"
fi

# Ask if user wants to configure AI API keys
echo ""
read -p "  Configure AI API keys now? (y/N) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]] || [ "$CONFIGURE_AI" = true ] && [[ $REPLY =~ ^[Yy]$ ]]; then
    echo -e "\n${CYAN}  AI API Key Configuration${NC}"
    echo -e "  ${YELLOW}(Press Enter to skip any provider)${NC}\n"

    # Claude (Anthropic)
    echo -e "  ${BOLD}Claude (Anthropic)${NC} - https://console.anthropic.com/"
    read -p "  API Key: " CLAUDE_KEY
    if [ -n "$CLAUDE_KEY" ]; then
        sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=$CLAUDE_KEY|" "$ENV_FILE"
        echo -e "  ${GREEN}✓${NC} Claude API key saved"
    fi

    # OpenAI
    echo -e "\n  ${BOLD}OpenAI${NC} - https://platform.openai.com/"
    read -p "  API Key: " OPENAI_KEY
    if [ -n "$OPENAI_KEY" ]; then
        sed -i.bak "s|^OPENAI_API_KEY=.*|OPENAI_API_KEY=$OPENAI_KEY|" "$ENV_FILE"
        echo -e "  ${GREEN}✓${NC} OpenAI API key saved"
    fi

    # Google Gemini
    echo -e "\n  ${BOLD}Google Gemini${NC} - https://makersuite.google.com/app/apikey"
    read -p "  API Key: " GEMINI_KEY
    if [ -n "$GEMINI_KEY" ]; then
        sed -i.bak "s|^GOOGLE_API_KEY=.*|GOOGLE_API_KEY=$GEMINI_KEY|" "$ENV_FILE"
        echo -e "  ${GREEN}✓${NC} Gemini API key saved"
    fi

    # Perplexity
    echo -e "\n  ${BOLD}Perplexity${NC} - https://www.perplexity.ai/settings/api"
    read -p "  API Key: " PERPLEXITY_KEY
    if [ -n "$PERPLEXITY_KEY" ]; then
        sed -i.bak "s|^PERPLEXITY_API_KEY=.*|PERPLEXITY_API_KEY=$PERPLEXITY_KEY|" "$ENV_FILE"
        echo -e "  ${GREEN}✓${NC} Perplexity API key saved"
    fi

    # Choose preferred provider
    echo -e "\n  ${BOLD}Preferred AI Provider:${NC}"
    echo -e "    [1] Claude (default)"
    echo -e "    [2] OpenAI"
    echo -e "    [3] Gemini"
    echo -e "    [4] Perplexity"
    read -p "  Select [1-4]: " PREF_CHOICE

    case $PREF_CHOICE in
        2) PREFERRED="openai" ;;
        3) PREFERRED="gemini" ;;
        4) PREFERRED="perplexity" ;;
        *) PREFERRED="claude" ;;
    esac
    sed -i.bak "s|^PREFERRED_AI_PROVIDER=.*|PREFERRED_AI_PROVIDER=$PREFERRED|" "$ENV_FILE"
    echo -e "  ${GREEN}✓${NC} Preferred provider: $PREFERRED"

    # Clean up backup files
    rm -f "$ENV_FILE.bak"

    echo -e "\n  ${GREEN}✓${NC} AI configuration complete"
else
    echo -e "  ${YELLOW}!${NC} Skipped. Edit .env later to add API keys"
fi

# =============================================================================
# Make Scripts Executable
# =============================================================================

echo -e "\n${CYAN}[6/7] Making scripts executable...${NC}"

chmod +x "$SCRIPT_DIR/ctf.py" 2>/dev/null || true
chmod +x "$SCRIPT_DIR/src/ctf_helper.py" 2>/dev/null || true
chmod +x "$SCRIPT_DIR/tools/"*.py 2>/dev/null || true
chmod +x "$SCRIPT_DIR/distributed/"*.py 2>/dev/null || true
chmod +x "$SCRIPT_DIR/distributed/"*.sh 2>/dev/null || true

echo -e "  ${GREEN}✓${NC} Scripts are executable"

# =============================================================================
# Check Optional Tools
# =============================================================================

echo -e "\n${CYAN}[7/7] Checking optional tools...${NC}"

# SageMath
if command -v sage &> /dev/null; then
    SAGE_VERSION=$(sage --version 2>/dev/null | head -n1)
    echo -e "  ${GREEN}✓${NC} SageMath found: $SAGE_VERSION"
else
    echo -e "  ${YELLOW}!${NC} SageMath not found (optional, for advanced crypto)"
    echo -e "      Install: brew install --cask sage (macOS)"
    echo -e "               sudo apt install sagemath (Ubuntu)"
fi

# Binwalk
if command -v binwalk &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} binwalk found"
else
    echo -e "  ${YELLOW}!${NC} binwalk not found (optional, for forensics)"
fi

# Steghide
if command -v steghide &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} steghide found"
else
    echo -e "  ${YELLOW}!${NC} steghide not found (optional, for steganography)"
fi

# Exiftool
if command -v exiftool &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} exiftool found"
else
    echo -e "  ${YELLOW}!${NC} exiftool not found (optional, for metadata)"
fi

# John the Ripper
if command -v john &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} john found"
else
    echo -e "  ${YELLOW}!${NC} john not found (optional, for hash cracking)"
fi

# Hashcat
if command -v hashcat &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} hashcat found"
else
    echo -e "  ${YELLOW}!${NC} hashcat not found (optional, for hash cracking)"
fi

# =============================================================================
# Create Activation Script
# =============================================================================

cat > "$SCRIPT_DIR/activate.sh" << 'ACTEOF'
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
ACTEOF

chmod +x "$SCRIPT_DIR/activate.sh"

# =============================================================================
# Complete
# =============================================================================

echo -e "\n${GREEN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}Installation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════════${NC}"

echo -e "\n${CYAN}Next steps:${NC}"
echo -e "  1. Activate environment:  ${YELLOW}source activate.sh${NC}"
echo -e "  2. Add API keys to:       ${YELLOW}.env${NC}"
echo -e "  3. Run the toolkit:       ${YELLOW}python ctf.py${NC}"

echo -e "\n${CYAN}Quick commands:${NC}"
echo -e "  python ctf.py                 # Main menu"
echo -e "  python ctf.py helper          # Interactive CTF helper"
echo -e "  python ctf.py track null      # Track Null CTF challenges"
echo -e "  python ctf.py writeup         # Create writeup"
echo -e "  python ctf.py solve decode X  # Decode data"

echo -e "\n${CYAN}CTF Competitions (Dec 2025):${NC}"
echo -e "  • Null CTF 2025        - Dec 5-7"
echo -e "  • P3rf3ctr00t CTF 2025 - Dec 5-7"
echo -e "  • WannaGame 2025       - Dec 6-8"

echo -e "\n${CYAN}Meeting: Saturday Dec 6, 14:00 @ Netzwerklabor B.1.24${NC}"
echo -e "\n${GREEN}Good luck and have fun! 🚩${NC}\n"
