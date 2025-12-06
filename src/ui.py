"""
CTF Helper Interactive User Interface
Rich terminal UI for displaying options, results, and interacting with users.
"""

import asyncio
from typing import List, Dict, Any, Optional, Callable, Awaitable
from dataclasses import dataclass
from enum import Enum

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.markdown import Markdown
from rich.syntax import Syntax
from rich.layout import Layout
from rich.live import Live
from prompt_toolkit import prompt
from prompt_toolkit.completion import WordCompleter

from logger import get_logger, LogCategory
from analyzers.base import AnalysisResult, Finding, Severity


class MenuOption:
    """Represents a menu option"""
    def __init__(
        self,
        key: str,
        label: str,
        description: str = "",
        action: Optional[Callable] = None,
        submenu: Optional[List["MenuOption"]] = None
    ):
        self.key = key
        self.label = label
        self.description = description
        self.action = action
        self.submenu = submenu


class CTFInterface:
    """
    Interactive terminal interface for CTF Helper.
    Provides menus, displays results, and handles user input.
    """

    def __init__(self):
        self.console = Console()
        self.logger = get_logger()
        self.history: List[Dict[str, Any]] = []
        self.current_target: Optional[str] = None

    def display_banner(self):
        """Display the CTF Helper banner"""
        banner = """
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ██████╗████████╗███████╗    ██╗  ██╗███████╗██╗     ██████╗ ███████╗██████╗ ║
║  ██╔════╝╚══██╔══╝██╔════╝    ██║  ██║██╔════╝██║     ██╔══██╗██╔════╝██╔══██╗║
║  ██║        ██║   █████╗      ███████║█████╗  ██║     ██████╔╝█████╗  ██████╔╝║
║  ██║        ██║   ██╔══╝      ██╔══██║██╔══╝  ██║     ██╔═══╝ ██╔══╝  ██╔══██╗║
║  ╚██████╗   ██║   ██║         ██║  ██║███████╗███████╗██║     ███████╗██║  ██║║
║   ╚═════╝   ╚═╝   ╚═╝         ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝     ╚══════╝╚═╝  ╚═╝║
║                                                                               ║
║                    Multi-AI Powered CTF Challenge Solver                      ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
        """
        self.console.print(banner, style="bold cyan")

    def display_main_menu(self) -> str:
        """Display and handle main menu"""
        menu = Table(title="Main Menu", show_header=False, box=None)
        menu.add_column("Key", style="bold cyan", width=5)
        menu.add_column("Option", style="white")
        menu.add_column("Description", style="dim")

        options = [
            ("1", "Scan Target", "Crawl and analyze a website/IP"),
            ("2", "Analyze File", "Forensics/stego analysis on a file"),
            ("3", "Decode/Crack", "Cryptography tools"),
            ("4", "Web Attacks", "Manual web vulnerability testing"),
            ("5", "AI Consult", "Ask AI about a challenge"),
            ("6", "Run Task", "Run a specific task/command"),
            ("7", "View Results", "View previous scan results"),
            ("8", "Settings", "Configure CTF Helper"),
            ("0", "Exit", "Exit CTF Helper"),
        ]

        for key, option, desc in options:
            menu.add_row(f"[{key}]", option, desc)

        self.console.print(Panel(menu, border_style="blue"))

        if self.current_target:
            self.console.print(f"[dim]Current target: {self.current_target}[/dim]\n")

        choice = Prompt.ask("Select option", choices=[o[0] for o in options], default="1")
        return choice

    def display_analyzer_menu(self, analyzer_type: str) -> str:
        """Display menu for specific analyzer"""
        from analyzers import WebAnalyzer, CryptoAnalyzer, ForensicsAnalyzer, SteganographyAnalyzer

        analyzers = {
            "web": WebAnalyzer,
            "crypto": CryptoAnalyzer,
            "forensics": ForensicsAnalyzer,
            "stego": SteganographyAnalyzer,
        }

        if analyzer_type not in analyzers:
            self.console.print(f"[red]Unknown analyzer: {analyzer_type}[/red]")
            return ""

        analyzer = analyzers[analyzer_type]()
        tests = analyzer.get_tests()

        table = Table(title=f"{analyzer.name.upper()} Tests", show_header=True)
        table.add_column("#", style="cyan", width=3)
        table.add_column("Test", style="white")
        table.add_column("Description", style="dim")

        for i, test in enumerate(tests, 1):
            table.add_row(str(i), test["name"], test["description"])

        table.add_row("0", "Back", "Return to main menu")

        self.console.print(Panel(table, border_style="green"))

        max_choice = len(tests)
        choice = IntPrompt.ask(
            "Select test",
            default=max_choice,  # Default to "full" which is usually last
        )

        if choice == 0:
            return "back"
        if 1 <= choice <= len(tests):
            return tests[choice - 1]["name"]

        return ""

    def display_results(self, result: AnalysisResult):
        """Display analysis results in a rich format"""
        # Create results panel
        if result.findings:
            findings_table = Table(title="Findings", show_header=True)
            findings_table.add_column("Severity", style="bold", width=10)
            findings_table.add_column("Title", style="white")
            findings_table.add_column("Details", style="dim")

            severity_colors = {
                Severity.CRITICAL: "red bold",
                Severity.HIGH: "red",
                Severity.MEDIUM: "yellow",
                Severity.LOW: "blue",
                Severity.INFO: "green",
            }

            for finding in result.findings:
                color = severity_colors.get(finding.severity, "white")
                findings_table.add_row(
                    f"[{color}]{finding.severity.value.upper()}[/{color}]",
                    finding.title,
                    finding.description[:50] + "..." if len(finding.description) > 50 else finding.description
                )

            self.console.print(findings_table)
            self.console.print()

            # Show detailed findings
            for finding in result.findings:
                if finding.severity in [Severity.CRITICAL, Severity.HIGH]:
                    self.console.print(Panel(
                        f"[bold]{finding.title}[/bold]\n\n"
                        f"{finding.description}\n\n"
                        f"[dim]Evidence:[/dim] {finding.evidence[:200] if finding.evidence else 'N/A'}\n\n"
                        f"[dim]Recommendation:[/dim] {finding.recommendation or 'N/A'}",
                        title=f"[{severity_colors[finding.severity]}]{finding.severity.value.upper()}[/]",
                        border_style=severity_colors[finding.severity].split()[0]
                    ))

        # Show suggestions
        if result.suggestions:
            suggestions_panel = "\n".join([f"• {s}" for s in result.suggestions])
            self.console.print(Panel(
                suggestions_panel,
                title="[bold blue]Suggestions[/bold blue]",
                border_style="blue"
            ))

        # Show next steps
        if result.next_steps:
            steps = "\n".join([f"{i}. {step}" for i, step in enumerate(result.next_steps, 1)])
            self.console.print(Panel(
                steps,
                title="[bold green]Next Steps[/bold green]",
                border_style="green"
            ))

        # Show potential flags
        flags = result.get_flag_candidates()
        if flags:
            self.console.print(Panel(
                "\n".join(flags),
                title="[bold red]POTENTIAL FLAGS FOUND![/bold red]",
                border_style="red"
            ))

    def display_crawl_results(self, crawl_data: Dict[str, Any]):
        """Display web crawl results"""
        # Attack surface summary
        tree = Tree("[bold]Attack Surface[/bold]")

        pages_branch = tree.add(f"[cyan]Pages Crawled: {crawl_data.get('pages_crawled', 0)}[/cyan]")

        if crawl_data.get('unique_paths'):
            paths_branch = tree.add("[green]Discovered Paths[/green]")
            for path in crawl_data['unique_paths'][:20]:
                paths_branch.add(path)
            if len(crawl_data['unique_paths']) > 20:
                paths_branch.add(f"... and {len(crawl_data['unique_paths']) - 20} more")

        if crawl_data.get('interesting_files'):
            files_branch = tree.add("[red]Interesting Files[/red]")
            for f in crawl_data['interesting_files']:
                files_branch.add(f"[bold]{f}[/bold]")

        if crawl_data.get('forms'):
            forms_branch = tree.add("[yellow]Forms Found[/yellow]")
            for form in crawl_data['forms'][:10]:
                form_node = forms_branch.add(f"{form['method']} {form['action']}")
                for inp in form.get('inputs', [])[:5]:
                    form_node.add(f"• {inp.get('name', 'unnamed')} ({inp.get('type', 'text')})")

        if crawl_data.get('api_endpoints'):
            api_branch = tree.add("[magenta]API Endpoints[/magenta]")
            for endpoint in crawl_data['api_endpoints'][:10]:
                api_branch.add(endpoint)

        if crawl_data.get('technologies'):
            tech_branch = tree.add("[blue]Technologies[/blue]")
            for tech in crawl_data['technologies']:
                tech_branch.add(tech)

        self.console.print(Panel(tree, title="Crawl Results", border_style="cyan"))

    def prompt_target(self, prompt_text: str = "Enter target URL or IP") -> str:
        """Prompt user for target input"""
        completer = WordCompleter([
            'http://', 'https://', 'localhost', '127.0.0.1'
        ])

        target = prompt(f"{prompt_text}: ", completer=completer)
        self.current_target = target
        self.logger.user_input("target", target)
        return target

    def prompt_file(self, prompt_text: str = "Enter file path") -> str:
        """Prompt user for file path"""
        file_path = Prompt.ask(prompt_text)
        self.logger.user_input("file", file_path)
        return file_path

    def prompt_text(self, prompt_text: str = "Enter text") -> str:
        """Prompt user for text input"""
        text = Prompt.ask(prompt_text)
        self.logger.user_input("text", text[:50])
        return text

    def prompt_choice(self, prompt_text: str, choices: List[str], default: str = None) -> str:
        """Prompt user to choose from options"""
        return Prompt.ask(prompt_text, choices=choices, default=default)

    def confirm(self, prompt_text: str, default: bool = True) -> bool:
        """Prompt for yes/no confirmation"""
        return Confirm.ask(prompt_text, default=default)

    def display_ai_response(self, response: str, provider: str = "AI"):
        """Display AI response in a formatted panel"""
        self.console.print(Panel(
            Markdown(response),
            title=f"[bold cyan]{provider} Analysis[/bold cyan]",
            border_style="cyan"
        ))

    def display_code(self, code: str, language: str = "python", title: str = "Code"):
        """Display syntax-highlighted code"""
        syntax = Syntax(code, language, theme="monokai", line_numbers=True)
        self.console.print(Panel(syntax, title=title, border_style="green"))

    def display_error(self, message: str):
        """Display error message"""
        self.console.print(f"[bold red]Error:[/bold red] {message}")

    def display_success(self, message: str):
        """Display success message"""
        self.console.print(f"[bold green]Success:[/bold green] {message}")

    def display_info(self, message: str):
        """Display info message"""
        self.console.print(f"[bold blue]Info:[/bold blue] {message}")

    def display_warning(self, message: str):
        """Display warning message"""
        self.console.print(f"[bold yellow]Warning:[/bold yellow] {message}")

    async def show_progress(
        self,
        task_description: str,
        task: Callable[[], Awaitable[Any]]
    ) -> Any:
        """Show progress spinner while running async task"""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            progress.add_task(description=task_description, total=None)
            result = await task()
        return result

    def display_help(self):
        """Display help information"""
        help_text = """
## CTF Helper - Quick Guide

### Main Features

1. **Scan Target** - Crawl a website and run automated security tests
2. **Analyze File** - Run forensics and steganography analysis
3. **Decode/Crack** - Cryptography tools for encoding/decoding
4. **Web Attacks** - Manual testing for SQL injection, XSS, etc.
5. **AI Consult** - Ask Claude, GPT, Gemini, or local models for help

### Tips

- Use `full` test to run all tests for an analyzer
- Check the `logs/` directory for detailed session logs
- Export results with the results menu option
- Configure AI providers in `.env` file

### Common CTF Patterns

- Check robots.txt, .git, .env files
- Look for base64 encoded strings
- Try common passwords: admin, password, flag
- Check image metadata with exiftool
- Use binwalk for embedded files

### Keyboard Shortcuts

- Ctrl+C: Cancel current operation
- q: Quit current menu
        """
        self.console.print(Panel(Markdown(help_text), title="Help", border_style="blue"))

    def display_settings_menu(self) -> str:
        """Display settings menu"""
        from config import get_config
        config = get_config()

        table = Table(title="Current Settings", show_header=True)
        table.add_column("Setting", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Preferred AI", config.ai.preferred_provider)
        table.add_row("Use Local Model", str(config.ai.use_local_model))
        table.add_row("Crawler Max Depth", str(config.crawler.max_depth))
        table.add_row("Crawler Max Pages", str(config.crawler.max_pages))
        table.add_row("Log Level", config.logging.log_level)

        # Check AI availability
        from ai_providers import AIOrchestrator
        ai = AIOrchestrator()
        available = ai.get_available_providers()
        table.add_row("Available AI Providers", ", ".join([p.value for p in available]) or "None")

        self.console.print(Panel(table, border_style="yellow"))

        settings_options = [
            ("1", "Change preferred AI provider"),
            ("2", "Configure crawler settings"),
            ("3", "Set log level"),
            ("4", "Export current config"),
            ("0", "Back to main menu"),
        ]

        for key, option in settings_options:
            self.console.print(f"  [{key}] {option}")

        return Prompt.ask("Select option", choices=[o[0] for o in settings_options], default="0")

    def display_task_menu(self) -> tuple:
        """Display task runner menu"""
        self.console.print(Panel(
            "[bold]Task Runner[/bold]\n\n"
            "Enter a command to run. Examples:\n"
            "• nmap -sV target.com\n"
            "• sqlmap -u 'http://target.com/?id=1'\n"
            "• gobuster dir -u http://target.com -w wordlist.txt\n"
            "• john --wordlist=rockyou.txt hash.txt\n"
            "• binwalk -e image.png\n\n"
            "Type 'back' to return to main menu.",
            title="Custom Tasks",
            border_style="magenta"
        ))

        command = Prompt.ask("Command")
        if command.lower() == 'back':
            return (None, None)

        confirm = self.confirm(f"Run: {command}?")
        return (command, confirm)

    def display_history(self):
        """Display command/scan history"""
        if not self.history:
            self.console.print("[yellow]No history yet[/yellow]")
            return

        table = Table(title="Session History", show_header=True)
        table.add_column("#", style="cyan", width=3)
        table.add_column("Time", style="dim")
        table.add_column("Action", style="white")
        table.add_column("Target", style="blue")
        table.add_column("Findings", style="yellow")

        for i, entry in enumerate(self.history[-20:], 1):
            table.add_row(
                str(i),
                entry.get('time', 'N/A'),
                entry.get('action', 'N/A'),
                entry.get('target', 'N/A')[:30],
                str(entry.get('findings', 0))
            )

        self.console.print(table)

    def add_to_history(self, action: str, target: str, findings: int = 0):
        """Add entry to session history"""
        from datetime import datetime
        self.history.append({
            'time': datetime.now().strftime('%H:%M:%S'),
            'action': action,
            'target': target,
            'findings': findings
        })
