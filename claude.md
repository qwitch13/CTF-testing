# CTF-Testing Project

## Overview

This is a multi-AI powered CTF (Capture The Flag) Challenge Solver toolkit designed for educational security research and competition use. The project provides comprehensive tools for participating in CTF competitions.

## Project Structure

```
CTF-testing/
├── src/                    # Main application source
│   ├── ctf_helper.py       # Main entry point & CLI
│   ├── config.py           # Configuration management
│   ├── logger.py           # Logging system
│   ├── ui.py               # Rich console interface
│   ├── crawler.py          # Web crawler
│   ├── task_runner.py      # Task execution
│   ├── ai_providers.py     # AI integration (Claude, OpenAI, Gemini, etc.)
│   └── analyzers/          # Challenge category analyzers
│       ├── base.py         # Base analyzer class
│       ├── web.py          # Web exploitation (SQLi, XSS, LFI, etc.)
│       ├── crypto.py       # Cryptography analysis
│       ├── forensics.py    # File forensics
│       ├── steganography.py # Hidden data extraction
│       └── sage_math.py    # Advanced crypto (RSA, ECC, Lattice attacks)
├── distributed/            # Distributed cracking system
│   ├── coordinator.py      # Central task coordinator
│   ├── worker.py           # Worker nodes
│   ├── protocol.py         # ZMQ messaging protocol
│   ├── tasks.py            # Task definitions
│   └── cli.py              # Distributed CLI
├── writeups/               # CTF writeup storage
├── whitepapers/            # Generated white papers
└── tools/                  # Additional CTF tools
```

## Key Features

### Analyzers
- **Web**: SQL injection, XSS, LFI/RFI, SSTI, command injection, header analysis
- **Crypto**: Encoding detection, cipher cracking, hash identification/cracking
- **Forensics**: File type detection, metadata extraction, binary analysis
- **Steganography**: LSB extraction, hidden file detection, image analysis
- **SageMath**: RSA attacks (Wiener, Boneh-Durfee, Hastad), ECC attacks, LLL

### AI Integration
- Claude (Anthropic)
- OpenAI GPT
- Google Gemini
- Perplexity
- Local models (Ollama)

### Distributed System
- Coordinator/worker architecture for distributed attacks
- RSA factorization across multiple machines
- Hash cracking with workload distribution

## Running the Application

```bash
# Interactive mode
python src/ctf_helper.py

# Quick scan
python src/ctf_helper.py scan https://target.com

# File analysis
python src/ctf_helper.py analyze ./challenge.png

# AI consultation
python src/ctf_helper.py ask "How do I exploit a format string vulnerability?"

# SageMath attacks
python src/ctf_helper.py sage rsa_wiener --n 12345... --e 65537
```

## Current CTF Competitions (Dec 2025)

### Null CTF 2025
- **Dates**: Dec 5-7, 2025 (15:00 UTC)
- **Team**: Tinfoil Hats
- **Categories**: Web, Pwn, Crypto, Reverse, Misc, Forensics
- **Writeup**: https://its.hcw.ac.at/hackmd/uEmy-yQUQVyqlJPzI5IiAA#

### P3rf3ctr00t CTF 2025
- **Dates**: Dec 5-7, 2025 (15:00 UTC)
- **Team**: Tinfoil Hats
- **Writeup**: https://its.hcw.ac.at/hackmd/PGOvh0yZShOjLYfM9Uer-Q#

### WannaGame Championship 2025
- **Dates**: Dec 6-8, 2025 (01:00 UTC)
- **Team**: Tinfoil Hats
- **Flag Format**: `W1{[\x20-\x7e]+}`
- **Writeup**: https://its.hcw.ac.at/hackmd/jCboDgiwTh-01xJV4xdpOg#

## Development Guidelines

1. **Writeups**: Document all solved challenges in the respective HackMD links
2. **White Papers**: Generate detailed technical analysis for complex challenges
3. **Code**: Add reusable exploit code to `tools/` directory
4. **Testing**: Always verify exploits in safe environments

## Environment Setup

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure API keys
cp .env.example .env
# Edit .env with your API keys
```

## Collaboration

- Location: Netzwerklabor B.1.24, FH Campus Wien
- Meeting: Saturday, Dec 6, 2025, 14:00
- Contact: itsec-ctf@fh-campuswien.ac.at
