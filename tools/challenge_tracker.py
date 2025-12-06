#!/usr/bin/env python3
"""
CTF Challenge Tracker
Track challenge progress, flags, and team coordination.
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List
from dataclasses import dataclass, field, asdict
from enum import Enum
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, BarColumn, TextColumn

console = Console()


class ChallengeStatus(Enum):
    UNSOLVED = "unsolved"
    IN_PROGRESS = "in_progress"
    SOLVED = "solved"
    BLOCKED = "blocked"


@dataclass
class Challenge:
    """Individual challenge entry"""
    name: str
    category: str
    points: int
    status: str = "unsolved"
    flag: Optional[str] = None
    solver: Optional[str] = None
    notes: str = ""
    started_at: Optional[str] = None
    solved_at: Optional[str] = None
    writeup_done: bool = False


@dataclass
class CTFSession:
    """CTF competition session"""
    ctf_id: str
    ctf_name: str
    start_time: str
    end_time: str
    team: str = "Tinfoil Hats"
    challenges: List[Challenge] = field(default_factory=list)
    total_points: int = 0
    rank: Optional[int] = None


CTF_INFO = {
    "null_ctf_2025": {
        "name": "Null CTF 2025",
        "start": "2025-12-05T15:00:00Z",
        "end": "2025-12-07T15:00:00Z",
        "hackmd": "https://its.hcw.ac.at/hackmd/uEmy-yQUQVyqlJPzI5IiAA#",
    },
    "p3rf3ctr00t_2025": {
        "name": "P3rf3ctr00t CTF 2025",
        "start": "2025-12-05T15:00:00Z",
        "end": "2025-12-07T15:00:00Z",
        "hackmd": "https://its.hcw.ac.at/hackmd/PGOvh0yZShOjLYfM9Uer-Q#",
    },
    "wannagame_2025": {
        "name": "WannaGame Championship 2025",
        "start": "2025-12-06T01:00:00Z",
        "end": "2025-12-08T01:00:00Z",
        "hackmd": "https://its.hcw.ac.at/hackmd/jCboDgiwTh-01xJV4xdpOg#",
        "flag_format": "W1{...}",
    },
}


class ChallengeTracker:
    """Track and manage CTF challenges"""

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = data_dir or Path(__file__).parent.parent / "sessions"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.sessions: Dict[str, CTFSession] = {}
        self._load_sessions()

    def _load_sessions(self):
        """Load all saved sessions"""
        for f in self.data_dir.glob("*.json"):
            try:
                data = json.loads(f.read_text())
                challenges = [Challenge(**c) for c in data.pop("challenges", [])]
                session = CTFSession(**data, challenges=challenges)
                self.sessions[session.ctf_id] = session
            except Exception as e:
                console.print(f"[yellow]Warning: Could not load {f}: {e}[/yellow]")

    def _save_session(self, session: CTFSession):
        """Save session to file"""
        path = self.data_dir / f"{session.ctf_id}.json"
        data = asdict(session)
        path.write_text(json.dumps(data, indent=2))

    def get_or_create_session(self, ctf_id: str) -> CTFSession:
        """Get existing session or create new one"""
        if ctf_id not in self.sessions:
            info = CTF_INFO.get(ctf_id, {})
            session = CTFSession(
                ctf_id=ctf_id,
                ctf_name=info.get("name", ctf_id),
                start_time=info.get("start", datetime.now().isoformat()),
                end_time=info.get("end", ""),
            )
            self.sessions[ctf_id] = session
            self._save_session(session)

        return self.sessions[ctf_id]

    def add_challenge(self, ctf_id: str, name: str, category: str, points: int) -> Challenge:
        """Add a new challenge to track"""
        session = self.get_or_create_session(ctf_id)

        # Check if exists
        for c in session.challenges:
            if c.name == name:
                console.print(f"[yellow]Challenge '{name}' already exists[/yellow]")
                return c

        challenge = Challenge(name=name, category=category, points=points)
        session.challenges.append(challenge)
        self._save_session(session)

        return challenge

    def update_challenge(self, ctf_id: str, name: str, **updates) -> Optional[Challenge]:
        """Update challenge properties"""
        session = self.get_or_create_session(ctf_id)

        for c in session.challenges:
            if c.name == name:
                for key, value in updates.items():
                    if hasattr(c, key):
                        setattr(c, key, value)

                # Update timestamps
                if updates.get("status") == "in_progress" and not c.started_at:
                    c.started_at = datetime.now().isoformat()
                if updates.get("status") == "solved" and not c.solved_at:
                    c.solved_at = datetime.now().isoformat()

                self._save_session(session)
                return c

        return None

    def start_challenge(self, ctf_id: str, name: str, solver: str) -> Optional[Challenge]:
        """Mark challenge as in progress"""
        return self.update_challenge(
            ctf_id, name,
            status="in_progress",
            solver=solver
        )

    def solve_challenge(self, ctf_id: str, name: str, flag: str, solver: str) -> Optional[Challenge]:
        """Mark challenge as solved with flag"""
        session = self.get_or_create_session(ctf_id)
        challenge = self.update_challenge(
            ctf_id, name,
            status="solved",
            flag=flag,
            solver=solver
        )

        if challenge:
            session.total_points += challenge.points
            self._save_session(session)

        return challenge

    def get_stats(self, ctf_id: str) -> Dict:
        """Get challenge statistics"""
        session = self.get_or_create_session(ctf_id)

        by_status = {"unsolved": 0, "in_progress": 0, "solved": 0, "blocked": 0}
        by_category = {}
        points_by_category = {}

        for c in session.challenges:
            by_status[c.status] = by_status.get(c.status, 0) + 1

            if c.category not in by_category:
                by_category[c.category] = {"total": 0, "solved": 0}
                points_by_category[c.category] = {"total": 0, "earned": 0}

            by_category[c.category]["total"] += 1
            points_by_category[c.category]["total"] += c.points

            if c.status == "solved":
                by_category[c.category]["solved"] += 1
                points_by_category[c.category]["earned"] += c.points

        return {
            "total_challenges": len(session.challenges),
            "by_status": by_status,
            "by_category": by_category,
            "points_by_category": points_by_category,
            "total_points": session.total_points,
        }

    def display_dashboard(self, ctf_id: str):
        """Display challenge dashboard"""
        session = self.get_or_create_session(ctf_id)
        stats = self.get_stats(ctf_id)
        info = CTF_INFO.get(ctf_id, {})

        # Header
        console.print(Panel.fit(
            f"[bold cyan]{session.ctf_name}[/bold cyan]\n"
            f"Team: {session.team}\n"
            f"Total Points: [green]{session.total_points}[/green]",
            title="CTF Dashboard"
        ))

        # Progress
        total = stats["total_challenges"]
        solved = stats["by_status"]["solved"]
        in_progress = stats["by_status"]["in_progress"]

        if total > 0:
            with Progress(
                TextColumn("[bold]{task.description}"),
                BarColumn(),
                TextColumn("{task.completed}/{task.total}"),
                console=console
            ) as progress:
                task = progress.add_task("Progress", total=total, completed=solved)

            console.print(f"\nSolved: {solved}/{total} ({100*solved/total:.1f}%)")
            console.print(f"In Progress: {in_progress}")

        # Category breakdown
        if stats["by_category"]:
            table = Table(title="\nBy Category")
            table.add_column("Category")
            table.add_column("Solved/Total")
            table.add_column("Points")

            for cat, data in sorted(stats["by_category"].items()):
                pts = stats["points_by_category"][cat]
                table.add_row(
                    cat,
                    f"{data['solved']}/{data['total']}",
                    f"{pts['earned']}/{pts['total']}"
                )

            console.print(table)

        # In Progress challenges
        in_prog = [c for c in session.challenges if c.status == "in_progress"]
        if in_prog:
            console.print("\n[bold yellow]Currently Working On:[/bold yellow]")
            for c in in_prog:
                console.print(f"  [{c.category}] {c.name} ({c.points} pts) - {c.solver or 'Unassigned'}")

        # Unsolved challenges
        unsolved = [c for c in session.challenges if c.status == "unsolved"]
        if unsolved:
            console.print(f"\n[bold]Unsolved ({len(unsolved)}):[/bold]")
            for c in sorted(unsolved, key=lambda x: x.points):
                console.print(f"  [{c.category}] {c.name} - {c.points} pts")

        # HackMD link
        if info.get("hackmd"):
            console.print(f"\n[dim]Writeups: {info['hackmd']}[/dim]")

    def display_challenges(self, ctf_id: str, status: Optional[str] = None, category: Optional[str] = None):
        """Display challenges in a table"""
        session = self.get_or_create_session(ctf_id)

        table = Table(title=f"{session.ctf_name} Challenges")
        table.add_column("Category", style="cyan")
        table.add_column("Name")
        table.add_column("Points", justify="right")
        table.add_column("Status")
        table.add_column("Solver")
        table.add_column("Writeup")

        for c in sorted(session.challenges, key=lambda x: (x.category, -x.points)):
            if status and c.status != status:
                continue
            if category and c.category.lower() != category.lower():
                continue

            status_style = {
                "solved": "[green]solved[/green]",
                "in_progress": "[yellow]working[/yellow]",
                "blocked": "[red]blocked[/red]",
                "unsolved": "[dim]unsolved[/dim]",
            }.get(c.status, c.status)

            table.add_row(
                c.category,
                c.name,
                str(c.points),
                status_style,
                c.solver or "",
                "[green]Y[/green]" if c.writeup_done else "[dim]N[/dim]"
            )

        console.print(table)


# CLI Interface
@click.group()
def cli():
    """CTF Challenge Tracker"""
    pass


@cli.command()
@click.argument('ctf_id')
def dashboard(ctf_id):
    """Show CTF dashboard"""
    tracker = ChallengeTracker()
    tracker.display_dashboard(ctf_id)


@cli.command()
@click.argument('ctf_id')
@click.option('--status', '-s', help='Filter by status')
@click.option('--category', '-c', help='Filter by category')
def list(ctf_id, status, category):
    """List challenges"""
    tracker = ChallengeTracker()
    tracker.display_challenges(ctf_id, status, category)


@cli.command()
@click.argument('ctf_id')
@click.argument('name')
@click.argument('category')
@click.argument('points', type=int)
def add(ctf_id, name, category, points):
    """Add a new challenge"""
    tracker = ChallengeTracker()
    challenge = tracker.add_challenge(ctf_id, name, category, points)
    console.print(f"[green]Added: [{category}] {name} - {points} pts[/green]")


@cli.command()
@click.argument('ctf_id')
@click.argument('name')
@click.option('--solver', '-s', required=True, help='Who is working on it')
def start(ctf_id, name, solver):
    """Start working on a challenge"""
    tracker = ChallengeTracker()
    challenge = tracker.start_challenge(ctf_id, name, solver)

    if challenge:
        console.print(f"[yellow]Started: {name} (assigned to {solver})[/yellow]")
    else:
        console.print(f"[red]Challenge '{name}' not found[/red]")


@cli.command()
@click.argument('ctf_id')
@click.argument('name')
@click.argument('flag')
@click.option('--solver', '-s', default='Team', help='Who solved it')
def solve(ctf_id, name, flag, solver):
    """Mark challenge as solved"""
    tracker = ChallengeTracker()
    challenge = tracker.solve_challenge(ctf_id, name, flag, solver)

    if challenge:
        console.print(f"[green]Solved: {name}[/green]")
        console.print(f"[green]Flag: {flag}[/green]")
        console.print(f"[green]+{challenge.points} points![/green]")
    else:
        console.print(f"[red]Challenge '{name}' not found[/red]")


@cli.command()
@click.argument('ctf_id')
@click.argument('name')
@click.argument('note')
def note(ctf_id, name, note):
    """Add a note to a challenge"""
    tracker = ChallengeTracker()
    challenge = tracker.update_challenge(ctf_id, name, notes=note)

    if challenge:
        console.print(f"[green]Note added to {name}[/green]")
    else:
        console.print(f"[red]Challenge '{name}' not found[/red]")


@cli.command()
@click.argument('ctf_id')
@click.argument('name')
def writeup_done(ctf_id, name):
    """Mark writeup as complete"""
    tracker = ChallengeTracker()
    challenge = tracker.update_challenge(ctf_id, name, writeup_done=True)

    if challenge:
        console.print(f"[green]Writeup marked as done for {name}[/green]")
    else:
        console.print(f"[red]Challenge '{name}' not found[/red]")


@cli.command()
def ctfs():
    """List available CTFs"""
    console.print("\n[bold]Available CTFs:[/bold]\n")

    for ctf_id, info in CTF_INFO.items():
        console.print(f"  [cyan]{ctf_id}[/cyan]")
        console.print(f"    Name: {info['name']}")
        console.print(f"    Start: {info['start']}")
        console.print(f"    End: {info['end']}")
        console.print(f"    Writeups: {info.get('hackmd', 'N/A')}")
        console.print()


@cli.command()
@click.argument('ctf_id')
def interactive(ctf_id):
    """Interactive challenge management"""
    tracker = ChallengeTracker()
    session = tracker.get_or_create_session(ctf_id)

    console.print(Panel.fit(
        f"[bold cyan]Challenge Tracker[/bold cyan]\n{session.ctf_name}",
        title="Interactive Mode"
    ))

    while True:
        console.print("\n[bold]Options:[/bold]")
        console.print("  [1] Show dashboard")
        console.print("  [2] Add challenge")
        console.print("  [3] Start challenge")
        console.print("  [4] Solve challenge")
        console.print("  [5] List all challenges")
        console.print("  [q] Quit")

        choice = Prompt.ask("Choice", choices=["1", "2", "3", "4", "5", "q"])

        if choice == "q":
            break
        elif choice == "1":
            tracker.display_dashboard(ctf_id)
        elif choice == "2":
            name = Prompt.ask("Challenge name")
            category = Prompt.ask("Category")
            points = int(Prompt.ask("Points"))
            tracker.add_challenge(ctf_id, name, category, points)
            console.print(f"[green]Added![/green]")
        elif choice == "3":
            name = Prompt.ask("Challenge name")
            solver = Prompt.ask("Who's working on it")
            tracker.start_challenge(ctf_id, name, solver)
            console.print(f"[yellow]Started![/yellow]")
        elif choice == "4":
            name = Prompt.ask("Challenge name")
            flag = Prompt.ask("Flag")
            solver = Prompt.ask("Solver", default="Team")
            challenge = tracker.solve_challenge(ctf_id, name, flag, solver)
            if challenge:
                console.print(f"[green]Solved! +{challenge.points} points[/green]")
        elif choice == "5":
            tracker.display_challenges(ctf_id)


if __name__ == "__main__":
    cli()
