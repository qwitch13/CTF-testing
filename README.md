# CTF Toolkit - Tinfoil Hats

Multi-AI Powered CTF Challenge Solver for FH Campus Wien IT Security Team.

---

## Quick Start

```bash
# 1. Install
./install.sh

# 2. Activate environment
source activate.sh

# 3. Run
python ctf.py
```

---

## Environment Activation

### Activate (Required before running any Python scripts)

```bash
# Method 1: Use the helper script (recommended)
source activate.sh

# Method 2: Manual activation
# macOS/Linux:
source venv/bin/activate

# Windows (Git Bash):
source venv/Scripts/activate

# Windows (CMD):
venv\Scripts\activate.bat

# Windows (PowerShell):
venv\Scripts\Activate.ps1
```

### Deactivate

```bash
deactivate
```

### Verify Activation

When activated, your prompt will show `(venv)`:
```
(venv) user@machine:~/CTF-testing$
```

---

## Scripts Reference

### Installation Scripts

| Script | Description | Usage |
|--------|-------------|-------|
| `install.sh` | Fresh installation | `./install.sh` |
| `reinstall.sh` | Clean reinstall (keeps user data) | `./reinstall.sh` |
| `uninstall.sh` | Remove toolkit | `./uninstall.sh` |
| `activate.sh` | Activate Python environment | `source activate.sh` |

---

### `install.sh` - Installation

Performs a complete installation of the CTF Toolkit.

```bash
./install.sh
```

**What it does:**
1. Checks Python 3.8+ and pip
2. Creates virtual environment (`venv/`)
3. Installs Python dependencies
4. Creates directory structure
5. Sets up `.env` configuration
6. Makes scripts executable
7. Checks for optional tools (SageMath, binwalk, etc.)

---

### `reinstall.sh` - Reinstallation

Performs a clean reinstall while preserving your work.

```bash
./reinstall.sh
```

**Preserves:**
- `.env` (API keys)
- `writeups/` (your writeups)
- `whitepapers/` (generated papers)
- `sessions/` (challenge tracking)
- `results/` (scan results)

**Removes & Recreates:**
- `venv/` (virtual environment)
- `logs/`
- Python cache (`__pycache__/`, `*.pyc`)

---

### `uninstall.sh` - Uninstallation

Flexible uninstall with multiple modes.

```bash
# Interactive mode (shows menu)
./uninstall.sh

# Command-line options:
./uninstall.sh --keep-data      # Light uninstall, keep user data
./uninstall.sh --remove-data    # Remove all user data
./uninstall.sh --remove-all     # Delete entire project
./uninstall.sh --export         # Export data before removing
./uninstall.sh --help           # Show help
```

**Uninstall Modes:**

| Mode | Removes | Keeps |
|------|---------|-------|
| Light (`--keep-data`) | venv, logs, cache | writeups, sessions, .env |
| Full (`--remove-data`) | All generated files | Source code |
| Complete (`--remove-all`) | Everything | Nothing |
| Export (`--export`) | All (after backup) | Backup in `~/ctf_toolkit_backup_*` |

---

### `activate.sh` - Environment Activation

Activates the virtual environment and sets up PATH.

```bash
source activate.sh
```

**Note:** Must use `source` (or `.`) - running directly won't work:
```bash
# Correct:
source activate.sh
. activate.sh

# Wrong (won't persist):
./activate.sh
bash activate.sh
```

---

## Main Application Scripts

### `ctf.py` - Main Launcher

Central entry point for all CTF tools.

```bash
# Show main menu and CTF info
python ctf.py

# Launch interactive helper
python ctf.py helper

# Challenge tracker
python ctf.py track null           # Null CTF dashboard
python ctf.py track p3rf3ct        # P3rf3ctr00t dashboard
python ctf.py track wannagame      # WannaGame dashboard

# Create writeup
python ctf.py writeup

# Generate white paper
python ctf.py whitepaper

# Quick solvers
python ctf.py solve decode "SGVsbG8="    # Decode Base64/Hex/etc
python ctf.py solve caesar "uryyb"        # Caesar cipher
python ctf.py solve hashid "5d41402..."   # Identify hash type
python ctf.py solve flags "text..."       # Find flag patterns
python ctf.py solve sqli --columns 5      # SQLi payloads
python ctf.py solve xss                   # XSS payloads
python ctf.py solve ssti                  # SSTI payloads
python ctf.py solve lfi                   # LFI payloads

# Show project info
python ctf.py info
```

---

### `src/ctf_helper.py` - Interactive CTF Helper

Full-featured interactive CTF assistant with AI integration.

```bash
python src/ctf_helper.py

# Or via main launcher:
python ctf.py helper
```

**Features:**
- Web scanning & crawling
- File analysis (forensics, steganography)
- Cryptography tools
- AI consultation (Claude, OpenAI, Gemini)
- SageMath crypto attacks
- Task automation

**Menu Options:**
1. Scan Target (URL/IP)
2. Analyze File
3. Crypto Tools
4. Web Attacks
5. AI Consult
6. Run Task
7. View Results
8. Settings

---

## Tool Scripts (`tools/`)

### `tools/writeup_generator.py` - Writeup Generator

Create formatted CTF challenge writeups.

```bash
python tools/writeup_generator.py create      # Interactive creation
python tools/writeup_generator.py list <ctf>  # List writeups
python tools/writeup_generator.py export <ctf> # Export all to markdown
python tools/writeup_generator.py template    # Show template
```

**Output Formats:**
- Markdown (full writeup)
- HackMD (copy-paste section)
- JSON (database storage)

---

### `tools/whitepaper_generator.py` - White Paper Generator

Generate technical white papers from challenge solutions.

```bash
python tools/whitepaper_generator.py create     # Interactive creation
python tools/whitepaper_generator.py list-vulns # List vulnerability types
python tools/whitepaper_generator.py template   # Show structure
```

**Supported Vulnerability Types:**
- SQL Injection (CWE-89)
- XSS (CWE-79)
- LFI/RFI (CWE-98)
- RCE (CWE-94)
- SSTI (CWE-1336)
- Deserialization (CWE-502)
- SSRF (CWE-918)
- XXE (CWE-611)
- Buffer Overflow (CWE-120)
- And more...

---

### `tools/quick_solvers.py` - Quick Solvers

Fast solutions for common CTF patterns.

```bash
# Decode (tries all encodings)
python tools/quick_solvers.py decode "SGVsbG8gV29ybGQ="

# Caesar cipher (all 25 shifts)
python tools/quick_solvers.py caesar "uryyb jbeyq"

# Hash identification
python tools/quick_solvers.py hashid "5d41402abc4b2a76b9719d911017c592"

# Generate hashes
python tools/quick_solvers.py genhash "password"

# Find flags in text
python tools/quick_solvers.py flags "The flag is flag{example}"

# SQL injection payloads
python tools/quick_solvers.py sqli --columns 5

# XSS payloads
python tools/quick_solvers.py xss

# SSTI payloads
python tools/quick_solvers.py ssti

# LFI payloads
python tools/quick_solvers.py lfi

# Pack address for exploits
python tools/quick_solvers.py pack 0x08048456

# Generate cyclic pattern
python tools/quick_solvers.py pattern 100
```

---

### `tools/challenge_tracker.py` - Challenge Tracker

Track challenge progress during CTF competitions.

```bash
# Show dashboard
python tools/challenge_tracker.py dashboard null_ctf_2025

# List challenges
python tools/challenge_tracker.py list null_ctf_2025
python tools/challenge_tracker.py list null_ctf_2025 --status solved
python tools/challenge_tracker.py list null_ctf_2025 --category Web

# Add challenge
python tools/challenge_tracker.py add null_ctf_2025 "Challenge Name" Web 100

# Start working on challenge
python tools/challenge_tracker.py start null_ctf_2025 "Challenge Name" --solver "YourName"

# Mark as solved
python tools/challenge_tracker.py solve null_ctf_2025 "Challenge Name" "flag{...}" --solver "YourName"

# Add note
python tools/challenge_tracker.py note null_ctf_2025 "Challenge Name" "Try SQL injection"

# Mark writeup done
python tools/challenge_tracker.py writeup-done null_ctf_2025 "Challenge Name"

# Interactive mode
python tools/challenge_tracker.py interactive null_ctf_2025

# List available CTFs
python tools/challenge_tracker.py ctfs
```

---

## Distributed System (`distributed/`)

Distributed cracking system for heavy computations.

### Start Coordinator

```bash
python distributed/cli.py coordinator --host 0.0.0.0 --port 5555
```

### Start Worker

```bash
python distributed/cli.py worker --coordinator HOST:5555
```

### Submit Tasks

```bash
# RSA factorization
python distributed/cli.py factor --coordinator HOST:5555 <n>

# Hash cracking
python distributed/cli.py crack-hash --coordinator HOST:5555 <hash> --type md5

# View status
python distributed/cli.py status --coordinator HOST:5555
```

---

## Directory Structure

```
CTF-testing/
├── ctf.py                 # Main launcher
├── install.sh             # Installation script
├── reinstall.sh           # Reinstallation script
├── uninstall.sh           # Uninstallation script
├── activate.sh            # Environment activation
├── requirements.txt       # Python dependencies
├── .env                   # API keys (create from .env.example)
├── claude.md              # Project documentation for AI
├── intro.txt              # CTF competition details
│
├── src/                   # Main application
│   ├── ctf_helper.py      # Interactive helper
│   ├── config.py          # Configuration
│   ├── crawler.py         # Web crawler
│   ├── ai_providers.py    # AI integration
│   └── analyzers/         # Challenge analyzers
│
├── tools/                 # Utility scripts
│   ├── writeup_generator.py
│   ├── whitepaper_generator.py
│   ├── quick_solvers.py
│   └── challenge_tracker.py
│
├── distributed/           # Distributed system
│   ├── coordinator.py
│   ├── worker.py
│   └── cli.py
│
├── writeups/              # Your writeups
│   ├── null_ctf_2025/
│   ├── p3rf3ctr00t_2025/
│   └── wannagame_2025/
│
├── whitepapers/           # Generated white papers
├── sessions/              # Challenge tracking data
├── results/               # Scan results
└── logs/                  # Application logs
```

---

## Configuration

### API Keys (`.env`)

```bash
# Edit .env file
nano .env

# Required for AI features:
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
GOOGLE_API_KEY=...
```

### Application Config (`ctf_config.yaml`)

Generated automatically, or create manually:

```yaml
crawler:
  max_depth: 3
  max_pages: 100
  timeout: 30

logging:
  log_level: INFO

ai:
  preferred_provider: claude
```

---

## CTF Competitions (December 2025)

| CTF | Dates | Writeups |
|-----|-------|----------|
| Null CTF 2025 | Dec 5-7 | [HackMD](https://its.hcw.ac.at/hackmd/uEmy-yQUQVyqlJPzI5IiAA#) |
| P3rf3ctr00t CTF 2025 | Dec 5-7 | [HackMD](https://its.hcw.ac.at/hackmd/PGOvh0yZShOjLYfM9Uer-Q#) |
| WannaGame 2025 | Dec 6-8 | [HackMD](https://its.hcw.ac.at/hackmd/jCboDgiwTh-01xJV4xdpOg#) |

**Meeting:** Saturday Dec 6, 14:00 @ Netzwerklabor B.1.24

---

## Troubleshooting

### "Command not found" errors

```bash
# Make sure environment is activated
source activate.sh
```

### "Module not found" errors

```bash
# Reinstall dependencies
pip install -r requirements.txt
```

### Permission denied

```bash
chmod +x install.sh reinstall.sh uninstall.sh activate.sh
```

### python-magic errors

```bash
# Install system library first:
# macOS:
brew install libmagic

# Ubuntu:
sudo apt-get install libmagic1
```

---

## Contact

- **Team:** Tinfoil Hats
- **Email:** itsec-ctf@fh-campuswien.ac.at
- **Location:** FH Campus Wien, Netzwerklabor B.1.24
