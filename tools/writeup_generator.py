#!/usr/bin/env python3
"""
CTF Writeup Generator
Generates formatted writeups for CTF challenges with AI assistance.
"""

import os
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
import json
import click
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.markdown import Markdown

# Add parent src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

try:
    from ai_providers import AIOrchestrator
except ImportError:
    AIOrchestrator = None

console = Console()


@dataclass
class Challenge:
    """Represents a CTF challenge"""
    name: str
    category: str
    points: int
    description: str
    attachments: List[str] = field(default_factory=list)
    hints: List[str] = field(default_factory=list)
    flag: Optional[str] = None
    solution_steps: List[str] = field(default_factory=list)
    code_snippets: Dict[str, str] = field(default_factory=dict)
    tools_used: List[str] = field(default_factory=list)
    difficulty: str = "Medium"
    author: str = "Tinfoil Hats"
    solved_by: str = ""
    time_spent: str = ""


CTF_COMPETITIONS = {
    "null_ctf_2025": {
        "name": "Null CTF 2025",
        "dates": "Dec 5-7, 2025",
        "hackmd": "https://its.hcw.ac.at/hackmd/uEmy-yQUQVyqlJPzI5IiAA#",
        "flag_format": "flag{...}",
    },
    "p3rf3ctr00t_2025": {
        "name": "P3rf3ctr00t CTF 2025",
        "dates": "Dec 5-7, 2025",
        "hackmd": "https://its.hcw.ac.at/hackmd/PGOvh0yZShOjLYfM9Uer-Q#",
        "flag_format": "flag{...}",
    },
    "wannagame_2025": {
        "name": "WannaGame Championship 2025",
        "dates": "Dec 6-8, 2025",
        "hackmd": "https://its.hcw.ac.at/hackmd/jCboDgiwTh-01xJV4xdpOg#",
        "flag_format": "W1{...}",
    },
}

CATEGORIES = [
    "Web",
    "Crypto",
    "Pwn",
    "Reverse",
    "Forensics",
    "Misc",
    "OSINT",
    "Steganography",
    "Mobile",
    "Hardware",
    "Blockchain",
]


class WriteupGenerator:
    """Generates CTF writeups in various formats"""

    def __init__(self, ctf_id: str):
        self.ctf_id = ctf_id
        self.ctf_info = CTF_COMPETITIONS.get(ctf_id, {})
        self.writeups_dir = Path(__file__).parent.parent / "writeups" / ctf_id
        self.writeups_dir.mkdir(parents=True, exist_ok=True)
        self.ai = AIOrchestrator() if AIOrchestrator else None

    def generate_markdown(self, challenge: Challenge) -> str:
        """Generate markdown writeup for a challenge"""
        md = f"""# {challenge.category} - {challenge.name}

**CTF:** {self.ctf_info.get('name', self.ctf_id)}
**Points:** {challenge.points}
**Difficulty:** {challenge.difficulty}
**Solved by:** {challenge.solved_by or 'Tinfoil Hats'}
{f"**Time spent:** {challenge.time_spent}" if challenge.time_spent else ""}

---

## Challenge Description

{challenge.description}

"""
        if challenge.attachments:
            md += "### Attachments\n"
            for att in challenge.attachments:
                md += f"- `{att}`\n"
            md += "\n"

        if challenge.hints:
            md += "### Hints\n"
            for hint in challenge.hints:
                md += f"- {hint}\n"
            md += "\n"

        md += "---\n\n## Solution\n\n"

        for i, step in enumerate(challenge.solution_steps, 1):
            md += f"### Step {i}\n\n{step}\n\n"

        if challenge.code_snippets:
            md += "---\n\n## Code\n\n"
            for name, code in challenge.code_snippets.items():
                lang = self._detect_language(name)
                md += f"### {name}\n\n```{lang}\n{code}\n```\n\n"

        if challenge.tools_used:
            md += "---\n\n## Tools Used\n\n"
            for tool in challenge.tools_used:
                md += f"- {tool}\n"
            md += "\n"

        md += f"""---

## Flag

```
{challenge.flag or 'FLAG_HERE'}
```

---

*Writeup by {challenge.author} - {self.ctf_info.get('name', self.ctf_id)}*
"""
        return md

    def generate_hackmd_section(self, challenge: Challenge) -> str:
        """Generate HackMD-compatible section for the shared document"""
        section = f"""
## [{challenge.category}] {challenge.name} - {challenge.points} pts

### Description
{challenge.description}

### Solution
"""
        for i, step in enumerate(challenge.solution_steps, 1):
            section += f"{i}. {step}\n"

        if challenge.code_snippets:
            section += "\n### Exploit Code\n"
            for name, code in challenge.code_snippets.items():
                lang = self._detect_language(name)
                section += f"```{lang}\n{code}\n```\n"

        section += f"""
### Flag
`{challenge.flag or 'FLAG_HERE'}`

*Solved by: {challenge.solved_by or 'Team'}*

---
"""
        return section

    def generate_json(self, challenge: Challenge) -> str:
        """Generate JSON representation for database storage"""
        return json.dumps({
            "ctf": self.ctf_id,
            "name": challenge.name,
            "category": challenge.category,
            "points": challenge.points,
            "difficulty": challenge.difficulty,
            "description": challenge.description,
            "attachments": challenge.attachments,
            "hints": challenge.hints,
            "flag": challenge.flag,
            "solution_steps": challenge.solution_steps,
            "code_snippets": challenge.code_snippets,
            "tools_used": challenge.tools_used,
            "author": challenge.author,
            "solved_by": challenge.solved_by,
            "time_spent": challenge.time_spent,
            "timestamp": datetime.now().isoformat(),
        }, indent=2)

    async def ai_enhance_writeup(self, challenge: Challenge) -> Challenge:
        """Use AI to enhance and improve the writeup"""
        if not self.ai:
            console.print("[yellow]AI not available, skipping enhancement[/yellow]")
            return challenge

        prompt = f"""Analyze this CTF challenge writeup and suggest improvements:

Challenge: {challenge.name} ({challenge.category})
Points: {challenge.points}
Description: {challenge.description}

Current Solution Steps:
{chr(10).join(f'{i+1}. {s}' for i, s in enumerate(challenge.solution_steps))}

Please provide:
1. Any missing steps that should be included
2. Technical details that would help readers understand the vulnerability
3. Alternative approaches if applicable
4. Learning points from this challenge

Format your response as structured suggestions."""

        try:
            response = await self.ai.query(prompt)
            if response.success:
                console.print(Panel(
                    Markdown(response.content),
                    title="AI Suggestions",
                    border_style="cyan"
                ))
        except Exception as e:
            console.print(f"[red]AI enhancement failed: {e}[/red]")

        return challenge

    def save_writeup(self, challenge: Challenge, formats: List[str] = None) -> Dict[str, Path]:
        """Save writeup in specified formats"""
        formats = formats or ["markdown", "hackmd", "json"]
        saved = {}

        safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in challenge.name.lower())

        if "markdown" in formats:
            md_path = self.writeups_dir / f"{safe_name}.md"
            md_path.write_text(self.generate_markdown(challenge))
            saved["markdown"] = md_path

        if "hackmd" in formats:
            hackmd_path = self.writeups_dir / f"{safe_name}_hackmd.md"
            hackmd_path.write_text(self.generate_hackmd_section(challenge))
            saved["hackmd"] = hackmd_path

        if "json" in formats:
            json_path = self.writeups_dir / f"{safe_name}.json"
            json_path.write_text(self.generate_json(challenge))
            saved["json"] = json_path

        return saved

    def _detect_language(self, filename: str) -> str:
        """Detect programming language from filename"""
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".c": "c",
            ".cpp": "cpp",
            ".sh": "bash",
            ".rb": "ruby",
            ".go": "go",
            ".rs": "rust",
            ".php": "php",
            ".sql": "sql",
            ".sage": "python",
        }
        for ext, lang in ext_map.items():
            if filename.endswith(ext):
                return lang
        return "text"


def interactive_writeup():
    """Interactive writeup creation"""
    console.print(Panel.fit(
        "[bold cyan]CTF Writeup Generator[/bold cyan]\n"
        "Create detailed challenge writeups",
        title="Writeup Generator"
    ))

    # Select CTF
    console.print("\n[bold]Available CTFs:[/bold]")
    for i, (ctf_id, info) in enumerate(CTF_COMPETITIONS.items(), 1):
        console.print(f"  [{i}] {info['name']} ({info['dates']})")

    ctf_choice = Prompt.ask("Select CTF", choices=[str(i) for i in range(1, len(CTF_COMPETITIONS) + 1)])
    ctf_id = list(CTF_COMPETITIONS.keys())[int(ctf_choice) - 1]

    generator = WriteupGenerator(ctf_id)

    # Collect challenge info
    console.print("\n[bold]Challenge Details:[/bold]")

    name = Prompt.ask("Challenge name")
    category = Prompt.ask("Category", choices=CATEGORIES, default="Web")
    points = int(Prompt.ask("Points", default="100"))
    difficulty = Prompt.ask("Difficulty", choices=["Easy", "Medium", "Hard", "Insane"], default="Medium")

    console.print("\n[dim]Enter description (end with empty line):[/dim]")
    description_lines = []
    while True:
        line = input()
        if not line:
            break
        description_lines.append(line)
    description = "\n".join(description_lines)

    # Solution steps
    console.print("\n[bold]Solution Steps:[/bold]")
    console.print("[dim]Enter each step, empty line to finish:[/dim]")
    steps = []
    step_num = 1
    while True:
        step = Prompt.ask(f"Step {step_num}", default="")
        if not step:
            break
        steps.append(step)
        step_num += 1

    # Code snippets
    code_snippets = {}
    if Confirm.ask("\nAdd code snippets?", default=False):
        while True:
            filename = Prompt.ask("Filename (e.g., exploit.py)", default="")
            if not filename:
                break
            console.print("[dim]Enter code (end with 'END' on its own line):[/dim]")
            code_lines = []
            while True:
                line = input()
                if line == "END":
                    break
                code_lines.append(line)
            code_snippets[filename] = "\n".join(code_lines)

    # Tools used
    tools = []
    tools_input = Prompt.ask("\nTools used (comma-separated)", default="")
    if tools_input:
        tools = [t.strip() for t in tools_input.split(",")]

    # Flag
    flag = Prompt.ask("\nFlag", default="")

    # Solved by
    solved_by = Prompt.ask("Solved by", default="Tinfoil Hats")

    # Create challenge object
    challenge = Challenge(
        name=name,
        category=category,
        points=points,
        description=description,
        solution_steps=steps,
        code_snippets=code_snippets,
        tools_used=tools,
        flag=flag,
        difficulty=difficulty,
        solved_by=solved_by,
    )

    # Generate and save
    saved = generator.save_writeup(challenge)

    console.print("\n[bold green]Writeups saved:[/bold green]")
    for fmt, path in saved.items():
        console.print(f"  {fmt}: {path}")

    # Show HackMD section for copy-paste
    console.print("\n[bold]Copy this to HackMD:[/bold]")
    console.print(Panel(
        generator.generate_hackmd_section(challenge),
        title=f"HackMD Section - {CTF_COMPETITIONS[ctf_id]['hackmd']}",
        border_style="green"
    ))


@click.group()
def cli():
    """CTF Writeup Generator"""
    pass


@cli.command()
def create():
    """Create a new writeup interactively"""
    interactive_writeup()


@cli.command()
@click.argument("ctf_id")
def list_writeups(ctf_id):
    """List all writeups for a CTF"""
    writeups_dir = Path(__file__).parent.parent / "writeups" / ctf_id

    if not writeups_dir.exists():
        console.print(f"[red]No writeups found for {ctf_id}[/red]")
        return

    console.print(f"\n[bold]Writeups for {CTF_COMPETITIONS.get(ctf_id, {}).get('name', ctf_id)}:[/bold]\n")

    for f in sorted(writeups_dir.glob("*.json")):
        data = json.loads(f.read_text())
        console.print(f"  [{data['category']}] {data['name']} - {data['points']} pts")


@cli.command()
@click.argument("ctf_id")
def export_all(ctf_id):
    """Export all writeups as combined markdown for HackMD"""
    writeups_dir = Path(__file__).parent.parent / "writeups" / ctf_id

    if not writeups_dir.exists():
        console.print(f"[red]No writeups found for {ctf_id}[/red]")
        return

    generator = WriteupGenerator(ctf_id)
    combined = f"# {CTF_COMPETITIONS.get(ctf_id, {}).get('name', ctf_id)} - Writeups\n\n"
    combined += f"**Team:** Tinfoil Hats\n"
    combined += f"**Dates:** {CTF_COMPETITIONS.get(ctf_id, {}).get('dates', 'N/A')}\n\n"
    combined += "---\n\n"

    for f in sorted(writeups_dir.glob("*.json")):
        data = json.loads(f.read_text())
        challenge = Challenge(**{k: v for k, v in data.items()
                                if k in Challenge.__dataclass_fields__})
        combined += generator.generate_hackmd_section(challenge)

    output_path = writeups_dir / "COMBINED_WRITEUPS.md"
    output_path.write_text(combined)

    console.print(f"[green]Combined writeups saved to: {output_path}[/green]")


@cli.command()
def template():
    """Show writeup template"""
    template = """## [Category] Challenge Name - XXX pts

### Description
<challenge description here>

### Solution

1. First, we notice that...
2. Next, we exploit...
3. Finally, we get the flag by...

### Exploit Code
```python
# exploit.py
import requests

url = "http://target.com/vulnerable"
payload = "..."

r = requests.get(url, params={"input": payload})
print(r.text)
```

### Flag
`flag{example_flag_here}`

*Solved by: Your Name*

---"""
    console.print(Panel(template, title="Writeup Template", border_style="cyan"))


if __name__ == "__main__":
    cli()
