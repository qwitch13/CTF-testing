"""
CTF Helper Logging System
Comprehensive logging for all CTF operations, tests, and AI interactions.
"""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from enum import Enum
import json
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.table import Table

from config import get_config, LogConfig


class LogCategory(Enum):
    """Categories for CTF logging"""
    GENERAL = "general"
    CRAWLER = "crawler"
    ANALYZER = "analyzer"
    AI = "ai"
    TEST = "test"
    USER = "user"
    RESULT = "result"
    ERROR = "error"


@dataclass
class LogEntry:
    """Structured log entry"""
    timestamp: datetime
    category: LogCategory
    level: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    target: Optional[str] = None  # URL/IP being tested


class CTFLogger:
    """
    Comprehensive logger for CTF Helper.
    Logs to file, console, and maintains structured session logs.
    """

    def __init__(self, session_id: Optional[str] = None):
        self.config = get_config().logging
        self.console = Console()
        self.session_id = session_id or datetime.now().strftime("%Y%m%d_%H%M%S")
        self.entries: List[LogEntry] = []
        self.test_results: List[Dict[str, Any]] = []

        # Setup logging directory
        self.log_dir = Path(self.config.log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # Setup Python logger
        self._setup_logger()

    def _setup_logger(self):
        """Setup Python logging with rich handler"""
        self.logger = logging.getLogger(f"ctf_helper_{self.session_id}")
        self.logger.setLevel(getattr(logging, self.config.log_level.upper()))

        # Clear existing handlers
        self.logger.handlers.clear()

        # Console handler with rich formatting
        if self.config.log_to_console:
            console_handler = RichHandler(
                console=self.console,
                show_time=True,
                show_path=False,
                markup=True,
            )
            console_handler.setLevel(logging.INFO)
            self.logger.addHandler(console_handler)

        # File handler
        if self.config.log_to_file:
            log_file = self.log_dir / f"ctf_session_{self.session_id}.log"
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.DEBUG)
            file_formatter = logging.Formatter(
                "%(asctime)s | %(levelname)-8s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            )
            file_handler.setFormatter(file_formatter)
            self.logger.addHandler(file_handler)

    def _create_entry(
        self,
        category: LogCategory,
        level: str,
        message: str,
        details: Dict[str, Any] = None,
        target: str = None
    ) -> LogEntry:
        """Create and store a log entry"""
        entry = LogEntry(
            timestamp=datetime.now(),
            category=category,
            level=level,
            message=message,
            details=details or {},
            target=target
        )
        self.entries.append(entry)
        return entry

    def info(self, message: str, category: LogCategory = LogCategory.GENERAL, **kwargs):
        """Log info message"""
        self._create_entry(category, "INFO", message, kwargs.get("details"), kwargs.get("target"))
        self.logger.info(f"[{category.value}] {message}")

    def debug(self, message: str, category: LogCategory = LogCategory.GENERAL, **kwargs):
        """Log debug message"""
        self._create_entry(category, "DEBUG", message, kwargs.get("details"), kwargs.get("target"))
        self.logger.debug(f"[{category.value}] {message}")

    def warning(self, message: str, category: LogCategory = LogCategory.GENERAL, **kwargs):
        """Log warning message"""
        self._create_entry(category, "WARNING", message, kwargs.get("details"), kwargs.get("target"))
        self.logger.warning(f"[{category.value}] {message}")

    def error(self, message: str, category: LogCategory = LogCategory.ERROR, **kwargs):
        """Log error message"""
        self._create_entry(category, "ERROR", message, kwargs.get("details"), kwargs.get("target"))
        self.logger.error(f"[{category.value}] {message}")

    def test_start(self, test_name: str, target: str, details: Dict[str, Any] = None):
        """Log the start of a test"""
        self.info(
            f"Starting test: {test_name}",
            category=LogCategory.TEST,
            target=target,
            details={"test_name": test_name, "status": "started", **(details or {})}
        )

    def test_result(
        self,
        test_name: str,
        target: str,
        success: bool,
        findings: List[str] = None,
        details: Dict[str, Any] = None
    ):
        """Log a test result"""
        result = {
            "timestamp": datetime.now().isoformat(),
            "test_name": test_name,
            "target": target,
            "success": success,
            "findings": findings or [],
            "details": details or {}
        }
        self.test_results.append(result)

        status = "[green]FOUND[/green]" if success else "[yellow]CLEAN[/yellow]"
        findings_str = f" - Findings: {', '.join(findings)}" if findings else ""
        self.logger.info(f"[test] {test_name}: {status}{findings_str}")

    def ai_request(self, provider: str, prompt_summary: str, target: str = None):
        """Log an AI request"""
        self.info(
            f"AI Request to {provider}: {prompt_summary[:100]}...",
            category=LogCategory.AI,
            target=target,
            details={"provider": provider, "prompt_summary": prompt_summary}
        )

    def ai_response(self, provider: str, response_summary: str, target: str = None):
        """Log an AI response"""
        self.info(
            f"AI Response from {provider}: {response_summary[:100]}...",
            category=LogCategory.AI,
            target=target,
            details={"provider": provider, "response_summary": response_summary}
        )

    def crawler_found(self, url: str, content_type: str, interesting: bool = False):
        """Log a crawled URL"""
        marker = "[bold magenta]*[/bold magenta] " if interesting else ""
        self.debug(
            f"{marker}Crawled: {url} ({content_type})",
            category=LogCategory.CRAWLER,
            target=url,
            details={"content_type": content_type, "interesting": interesting}
        )

    def user_input(self, action: str, value: str):
        """Log user input/action"""
        self.info(
            f"User action: {action} = {value}",
            category=LogCategory.USER,
            details={"action": action, "value": value}
        )

    def finding(self, category: str, description: str, severity: str = "info", target: str = None):
        """Log a security finding"""
        color = {
            "critical": "red",
            "high": "orange",
            "medium": "yellow",
            "low": "blue",
            "info": "green"
        }.get(severity, "white")

        self.logger.info(f"[bold {color}]FINDING[/bold {color}] [{category}] {description}")
        self._create_entry(
            LogCategory.RESULT,
            "FINDING",
            description,
            {"category": category, "severity": severity},
            target
        )

    def display_results_summary(self):
        """Display a summary table of all test results"""
        if not self.test_results:
            self.console.print("[yellow]No test results to display[/yellow]")
            return

        table = Table(title="Test Results Summary")
        table.add_column("Test", style="cyan")
        table.add_column("Target", style="blue")
        table.add_column("Status", justify="center")
        table.add_column("Findings", style="yellow")

        for result in self.test_results:
            status = "[green]FOUND[/green]" if result["success"] else "[dim]CLEAN[/dim]"
            findings = ", ".join(result["findings"][:3]) if result["findings"] else "-"
            if len(result["findings"]) > 3:
                findings += f" (+{len(result['findings']) - 3} more)"

            table.add_row(
                result["test_name"],
                result["target"][:50],
                status,
                findings
            )

        self.console.print(table)

    def display_findings(self):
        """Display all findings in a panel"""
        findings = [e for e in self.entries if e.level == "FINDING"]
        if not findings:
            self.console.print("[yellow]No findings discovered[/yellow]")
            return

        content = ""
        for f in findings:
            severity = f.details.get("severity", "info")
            color = {"critical": "red", "high": "orange", "medium": "yellow", "low": "blue", "info": "green"}.get(severity, "white")
            content += f"[{color}][{severity.upper()}][/{color}] {f.message}\n"
            if f.target:
                content += f"  Target: {f.target}\n"
            content += "\n"

        self.console.print(Panel(content, title="[bold red]Security Findings[/bold red]", border_style="red"))

    def export_session(self, path: Path = None):
        """Export the session log to JSON"""
        if path is None:
            path = self.log_dir / f"session_{self.session_id}.json"

        data = {
            "session_id": self.session_id,
            "start_time": self.entries[0].timestamp.isoformat() if self.entries else None,
            "end_time": datetime.now().isoformat(),
            "entries": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "category": e.category.value,
                    "level": e.level,
                    "message": e.message,
                    "details": e.details,
                    "target": e.target
                }
                for e in self.entries
            ],
            "test_results": self.test_results
        }

        with open(path, "w") as f:
            json.dump(data, f, indent=2)

        self.info(f"Session exported to {path}")
        return path


# Global logger instance
_logger: Optional[CTFLogger] = None


def get_logger() -> CTFLogger:
    """Get the global logger instance"""
    global _logger
    if _logger is None:
        _logger = CTFLogger()
    return _logger


def set_logger(logger: CTFLogger):
    """Set the global logger instance"""
    global _logger
    _logger = logger
