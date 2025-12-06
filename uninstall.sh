#!/bin/bash
#
# CTF Toolkit Uninstallation Script
# Removes the toolkit with options to preserve or delete user data
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${CYAN}"
cat << 'EOF'
╔═══════════════════════════════════════════════════════════════╗
║              CTF Toolkit - Uninstallation                     ║
╚═══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

# =============================================================================
# Options
# =============================================================================

REMOVE_DATA=false
REMOVE_ALL=false
EXPORT_DATA=false

show_help() {
    echo "Usage: ./uninstall.sh [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --keep-data     Keep user data (writeups, sessions, configs)"
    echo "  --remove-data   Remove all user data"
    echo "  --remove-all    Remove everything including the project directory"
    echo "  --export        Export user data before uninstalling"
    echo "  -h, --help      Show this help message"
    echo ""
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --keep-data)
            REMOVE_DATA=false
            shift
            ;;
        --remove-data)
            REMOVE_DATA=true
            shift
            ;;
        --remove-all)
            REMOVE_ALL=true
            REMOVE_DATA=true
            shift
            ;;
        --export)
            EXPORT_DATA=true
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            show_help
            exit 1
            ;;
    esac
done

# =============================================================================
# Interactive Mode (if no flags)
# =============================================================================

if [ "$REMOVE_DATA" = false ] && [ "$REMOVE_ALL" = false ]; then
    echo -e "${BOLD}Choose uninstall mode:${NC}\n"
    echo -e "  ${CYAN}[1]${NC} Light uninstall (keep user data)"
    echo -e "      Removes: venv, logs, cache"
    echo -e "      Keeps: writeups, whitepapers, sessions, .env\n"
    echo -e "  ${YELLOW}[2]${NC} Full uninstall (remove user data)"
    echo -e "      Removes: Everything except source code\n"
    echo -e "  ${RED}[3]${NC} Complete removal (delete everything)"
    echo -e "      Removes: Entire project directory\n"
    echo -e "  ${GREEN}[4]${NC} Export data and uninstall"
    echo -e "      Exports user data to ~/ctf_backup then uninstalls\n"
    echo -e "  [q] Cancel\n"

    read -p "Select option [1-4/q]: " -n 1 -r
    echo

    case $REPLY in
        1)
            REMOVE_DATA=false
            ;;
        2)
            REMOVE_DATA=true
            ;;
        3)
            REMOVE_ALL=true
            REMOVE_DATA=true
            ;;
        4)
            EXPORT_DATA=true
            REMOVE_DATA=true
            ;;
        q|Q)
            echo -e "${YELLOW}Uninstall cancelled.${NC}"
            exit 0
            ;;
        *)
            echo -e "${RED}Invalid option. Cancelled.${NC}"
            exit 1
            ;;
    esac
fi

# =============================================================================
# Final Confirmation
# =============================================================================

echo -e "\n${YELLOW}${BOLD}WARNING: This action cannot be undone!${NC}\n"

if [ "$REMOVE_ALL" = true ]; then
    echo -e "${RED}Will DELETE the entire project directory:${NC}"
    echo -e "  $SCRIPT_DIR"
elif [ "$REMOVE_DATA" = true ]; then
    echo -e "${RED}Will DELETE:${NC}"
    echo -e "  • venv/ (virtual environment)"
    echo -e "  • logs/"
    echo -e "  • sessions/"
    echo -e "  • results/"
    echo -e "  • writeups/"
    echo -e "  • whitepapers/"
    echo -e "  • .env"
    echo -e "  • __pycache__/"
else
    echo -e "${YELLOW}Will DELETE:${NC}"
    echo -e "  • venv/ (virtual environment)"
    echo -e "  • logs/"
    echo -e "  • __pycache__/"
    echo -e "\n${GREEN}Will KEEP:${NC}"
    echo -e "  • writeups/"
    echo -e "  • whitepapers/"
    echo -e "  • sessions/"
    echo -e "  • results/"
    echo -e "  • .env"
fi

echo ""
read -p "Are you sure you want to continue? (type 'yes' to confirm): " -r
if [[ ! $REPLY == "yes" ]]; then
    echo -e "${YELLOW}Uninstall cancelled.${NC}"
    exit 0
fi

# =============================================================================
# Export Data (if requested)
# =============================================================================

if [ "$EXPORT_DATA" = true ]; then
    echo -e "\n${CYAN}[1/4] Exporting user data...${NC}"

    EXPORT_DIR="$HOME/ctf_toolkit_backup_$(date +%Y%m%d_%H%M%S)"
    mkdir -p "$EXPORT_DIR"

    # Export writeups
    if [ -d "$SCRIPT_DIR/writeups" ] && [ "$(ls -A $SCRIPT_DIR/writeups 2>/dev/null)" ]; then
        cp -r "$SCRIPT_DIR/writeups" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported writeups/"
    fi

    # Export whitepapers
    if [ -d "$SCRIPT_DIR/whitepapers" ] && [ "$(ls -A $SCRIPT_DIR/whitepapers 2>/dev/null)" ]; then
        cp -r "$SCRIPT_DIR/whitepapers" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported whitepapers/"
    fi

    # Export sessions
    if [ -d "$SCRIPT_DIR/sessions" ] && [ "$(ls -A $SCRIPT_DIR/sessions 2>/dev/null)" ]; then
        cp -r "$SCRIPT_DIR/sessions" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported sessions/"
    fi

    # Export results
    if [ -d "$SCRIPT_DIR/results" ] && [ "$(ls -A $SCRIPT_DIR/results 2>/dev/null)" ]; then
        cp -r "$SCRIPT_DIR/results" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported results/"
    fi

    # Export .env (without sensitive keys displayed)
    if [ -f "$SCRIPT_DIR/.env" ]; then
        cp "$SCRIPT_DIR/.env" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported .env"
    fi

    # Export custom config
    if [ -f "$SCRIPT_DIR/ctf_config.yaml" ]; then
        cp "$SCRIPT_DIR/ctf_config.yaml" "$EXPORT_DIR/"
        echo -e "  ${GREEN}✓${NC} Exported ctf_config.yaml"
    fi

    echo -e "\n  ${GREEN}Data exported to: $EXPORT_DIR${NC}"
else
    echo -e "\n${CYAN}[1/4] Skipping export...${NC}"
fi

# =============================================================================
# Deactivate Virtual Environment
# =============================================================================

echo -e "\n${CYAN}[2/4] Deactivating virtual environment...${NC}"

if [ -n "$VIRTUAL_ENV" ]; then
    deactivate 2>/dev/null || true
    echo -e "  ${GREEN}✓${NC} Virtual environment deactivated"
else
    echo -e "  ${GREEN}✓${NC} No active virtual environment"
fi

# =============================================================================
# Remove Files
# =============================================================================

echo -e "\n${CYAN}[3/4] Removing files...${NC}"

# Always remove these
ALWAYS_REMOVE=(
    "venv"
    "logs"
    "__pycache__"
    "src/__pycache__"
    "src/analyzers/__pycache__"
    "tools/__pycache__"
    "distributed/__pycache__"
    "activate.sh"
)

for item in "${ALWAYS_REMOVE[@]}"; do
    if [ -e "$SCRIPT_DIR/$item" ]; then
        rm -rf "$SCRIPT_DIR/$item"
        echo -e "  ${GREEN}✓${NC} Removed $item"
    fi
done

# Remove Python cache files
find "$SCRIPT_DIR" -type f -name "*.pyc" -delete 2>/dev/null || true
find "$SCRIPT_DIR" -type f -name "*.pyo" -delete 2>/dev/null || true
find "$SCRIPT_DIR" -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
echo -e "  ${GREEN}✓${NC} Removed Python cache files"

# Remove user data if requested
if [ "$REMOVE_DATA" = true ]; then
    USER_DATA=(
        "writeups"
        "whitepapers"
        "sessions"
        "results"
        ".env"
        "ctf_config.yaml"
    )

    for item in "${USER_DATA[@]}"; do
        if [ -e "$SCRIPT_DIR/$item" ]; then
            rm -rf "$SCRIPT_DIR/$item"
            echo -e "  ${GREEN}✓${NC} Removed $item"
        fi
    done
fi

# =============================================================================
# Complete Removal (if requested)
# =============================================================================

if [ "$REMOVE_ALL" = true ]; then
    echo -e "\n${CYAN}[4/4] Removing project directory...${NC}"

    # Move to parent directory
    PARENT_DIR="$(dirname "$SCRIPT_DIR")"
    PROJECT_NAME="$(basename "$SCRIPT_DIR")"

    cd "$PARENT_DIR"

    # Remove the entire project directory
    rm -rf "$SCRIPT_DIR"

    echo -e "  ${GREEN}✓${NC} Removed $PROJECT_NAME/"

    echo -e "\n${GREEN}════════════════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}Complete removal finished!${NC}"
    echo -e "${GREEN}════════════════════════════════════════════════════════════════${NC}"

    if [ "$EXPORT_DATA" = true ]; then
        echo -e "\n${CYAN}Your data was exported to:${NC}"
        echo -e "  $EXPORT_DIR"
    fi

    echo -e "\n${YELLOW}The CTF Toolkit has been completely removed.${NC}"
    echo ""
    exit 0
else
    echo -e "\n${CYAN}[4/4] Cleanup complete...${NC}"
fi

# =============================================================================
# Summary
# =============================================================================

echo -e "\n${GREEN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}Uninstallation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════════${NC}"

if [ "$EXPORT_DATA" = true ]; then
    echo -e "\n${CYAN}Your data was exported to:${NC}"
    echo -e "  $EXPORT_DIR"
fi

if [ "$REMOVE_DATA" = false ]; then
    echo -e "\n${CYAN}Preserved data:${NC}"
    [ -d "$SCRIPT_DIR/writeups" ] && echo -e "  • writeups/"
    [ -d "$SCRIPT_DIR/whitepapers" ] && echo -e "  • whitepapers/"
    [ -d "$SCRIPT_DIR/sessions" ] && echo -e "  • sessions/"
    [ -d "$SCRIPT_DIR/results" ] && echo -e "  • results/"
    [ -f "$SCRIPT_DIR/.env" ] && echo -e "  • .env"
fi

echo -e "\n${CYAN}To reinstall:${NC}"
echo -e "  ./install.sh"

echo ""
