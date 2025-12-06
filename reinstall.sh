#!/bin/bash
#
# CTF Toolkit Reinstallation Script
# Performs a clean reinstall while preserving user data
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${CYAN}"
cat << 'EOF'
╔═══════════════════════════════════════════════════════════════╗
║              CTF Toolkit - Reinstallation                     ║
╚═══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

# =============================================================================
# Confirmation
# =============================================================================

echo -e "${YELLOW}This will perform a clean reinstall of the CTF Toolkit.${NC}"
echo -e "\n${GREEN}Will PRESERVE:${NC}"
echo -e "  • .env (API keys and configuration)"
echo -e "  • writeups/ (your challenge writeups)"
echo -e "  • whitepapers/ (generated white papers)"
echo -e "  • sessions/ (challenge tracking data)"
echo -e "  • results/ (scan results)"

echo -e "\n${RED}Will REMOVE:${NC}"
echo -e "  • venv/ (virtual environment)"
echo -e "  • logs/ (log files)"
echo -e "  • __pycache__/ (Python cache)"
echo -e "  • *.pyc files"

echo ""
read -p "Continue with reinstall? (y/N) " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo -e "${YELLOW}Reinstall cancelled.${NC}"
    exit 0
fi

# =============================================================================
# Backup Important Files
# =============================================================================

echo -e "\n${CYAN}[1/5] Backing up user data...${NC}"

BACKUP_DIR="$SCRIPT_DIR/.reinstall_backup_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"

# Backup .env if exists
if [ -f "$SCRIPT_DIR/.env" ]; then
    cp "$SCRIPT_DIR/.env" "$BACKUP_DIR/.env"
    echo -e "  ${GREEN}✓${NC} Backed up .env"
fi

# Backup any custom configs
if [ -f "$SCRIPT_DIR/ctf_config.yaml" ]; then
    cp "$SCRIPT_DIR/ctf_config.yaml" "$BACKUP_DIR/"
    echo -e "  ${GREEN}✓${NC} Backed up ctf_config.yaml"
fi

echo -e "  ${GREEN}✓${NC} Backup created at $BACKUP_DIR"

# =============================================================================
# Clean Up
# =============================================================================

echo -e "\n${CYAN}[2/5] Cleaning up old installation...${NC}"

# Deactivate virtual environment if active
if [ -n "$VIRTUAL_ENV" ]; then
    deactivate 2>/dev/null || true
fi

# Remove virtual environment
if [ -d "$SCRIPT_DIR/venv" ]; then
    rm -rf "$SCRIPT_DIR/venv"
    echo -e "  ${GREEN}✓${NC} Removed venv/"
fi

# Remove logs
if [ -d "$SCRIPT_DIR/logs" ]; then
    rm -rf "$SCRIPT_DIR/logs"
    echo -e "  ${GREEN}✓${NC} Removed logs/"
fi

# Remove Python cache
find "$SCRIPT_DIR" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "$SCRIPT_DIR" -type f -name "*.pyc" -delete 2>/dev/null || true
find "$SCRIPT_DIR" -type f -name "*.pyo" -delete 2>/dev/null || true
echo -e "  ${GREEN}✓${NC} Removed Python cache files"

# Remove .egg-info if exists
find "$SCRIPT_DIR" -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true

# =============================================================================
# Restore Backups
# =============================================================================

echo -e "\n${CYAN}[3/5] Restoring user data...${NC}"

# Restore .env
if [ -f "$BACKUP_DIR/.env" ]; then
    cp "$BACKUP_DIR/.env" "$SCRIPT_DIR/.env"
    echo -e "  ${GREEN}✓${NC} Restored .env"
fi

# Restore custom config
if [ -f "$BACKUP_DIR/ctf_config.yaml" ]; then
    cp "$BACKUP_DIR/ctf_config.yaml" "$SCRIPT_DIR/"
    echo -e "  ${GREEN}✓${NC} Restored ctf_config.yaml"
fi

# Clean up backup directory
rm -rf "$BACKUP_DIR"
echo -e "  ${GREEN}✓${NC} Cleaned up temporary backup"

# =============================================================================
# Run Fresh Install
# =============================================================================

echo -e "\n${CYAN}[4/5] Running fresh installation...${NC}"

# Run install script
if [ -f "$SCRIPT_DIR/install.sh" ]; then
    bash "$SCRIPT_DIR/install.sh"
else
    echo -e "${RED}Error: install.sh not found${NC}"
    exit 1
fi

# =============================================================================
# Verify Installation
# =============================================================================

echo -e "\n${CYAN}[5/5] Verifying installation...${NC}"

# Check virtual environment
if [ -d "$SCRIPT_DIR/venv" ]; then
    echo -e "  ${GREEN}✓${NC} Virtual environment created"
else
    echo -e "  ${RED}✗${NC} Virtual environment missing"
fi

# Check key files
KEY_FILES=("ctf.py" "src/ctf_helper.py" "tools/writeup_generator.py")
for file in "${KEY_FILES[@]}"; do
    if [ -f "$SCRIPT_DIR/$file" ]; then
        echo -e "  ${GREEN}✓${NC} $file exists"
    else
        echo -e "  ${RED}✗${NC} $file missing"
    fi
done

# =============================================================================
# Complete
# =============================================================================

echo -e "\n${GREEN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}Reinstallation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════════${NC}"

echo -e "\n${CYAN}Your data has been preserved:${NC}"
echo -e "  • writeups/"
echo -e "  • whitepapers/"
echo -e "  • sessions/"
echo -e "  • .env"

echo -e "\n${CYAN}To start:${NC}"
echo -e "  source activate.sh"
echo -e "  python ctf.py"
echo ""
