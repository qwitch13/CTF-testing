"""
CTF Task Runner
Executes specific tasks, commands, and custom workflows.
"""

import asyncio
import subprocess
import shlex
from typing import Dict, List, Any, Optional, Callable, Awaitable
from dataclasses import dataclass, field
from pathlib import Path
from enum import Enum

from logger import get_logger, LogCategory
from config import get_config


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class TaskResult:
    """Result of a task execution"""
    task_name: str
    status: TaskStatus
    output: str = ""
    error: str = ""
    return_code: int = 0
    duration: float = 0.0
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Task:
    """Represents a runnable task"""
    name: str
    description: str
    command: Optional[str] = None
    function: Optional[Callable[..., Awaitable[TaskResult]]] = None
    requires_target: bool = False
    requires_file: bool = False
    category: str = "general"
    dangerous: bool = False  # Requires confirmation


class TaskRunner:
    """
    Runs tasks including shell commands and custom functions.
    """

    def __init__(self):
        self.logger = get_logger()
        self.config = get_config()
        self.running_tasks: Dict[str, asyncio.Task] = {}
        self.results: List[TaskResult] = []

        # Built-in tasks
        self._builtin_tasks = self._create_builtin_tasks()

    def _create_builtin_tasks(self) -> Dict[str, Task]:
        """Create built-in CTF tasks"""
        return {
            # Reconnaissance
            "nmap_quick": Task(
                name="nmap_quick",
                description="Quick Nmap scan (top 1000 ports)",
                command="nmap -sV -sC -T4 {target}",
                requires_target=True,
                category="recon"
            ),
            "nmap_full": Task(
                name="nmap_full",
                description="Full Nmap scan (all ports)",
                command="nmap -sV -sC -p- -T4 {target}",
                requires_target=True,
                category="recon"
            ),
            "whatweb": Task(
                name="whatweb",
                description="Web technology fingerprinting",
                command="whatweb -a 3 {target}",
                requires_target=True,
                category="recon"
            ),

            # Directory/File Discovery
            "gobuster": Task(
                name="gobuster",
                description="Directory brute-force with gobuster",
                command="gobuster dir -u {target} -w /usr/share/wordlists/dirb/common.txt -t 50",
                requires_target=True,
                category="discovery"
            ),
            "ffuf": Task(
                name="ffuf",
                description="Fast web fuzzer",
                command="ffuf -u {target}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403",
                requires_target=True,
                category="discovery"
            ),
            "nikto": Task(
                name="nikto",
                description="Web vulnerability scanner",
                command="nikto -h {target}",
                requires_target=True,
                category="discovery"
            ),

            # SQL Injection
            "sqlmap_basic": Task(
                name="sqlmap_basic",
                description="Basic SQLMap scan",
                command="sqlmap -u '{target}' --batch --level=2 --risk=2",
                requires_target=True,
                category="sqli"
            ),
            "sqlmap_dump": Task(
                name="sqlmap_dump",
                description="SQLMap database dump",
                command="sqlmap -u '{target}' --batch --dump",
                requires_target=True,
                category="sqli",
                dangerous=True
            ),

            # Password Cracking
            "john_wordlist": Task(
                name="john_wordlist",
                description="John the Ripper with rockyou",
                command="john --wordlist=/usr/share/wordlists/rockyou.txt {file}",
                requires_file=True,
                category="cracking"
            ),
            "hashcat_md5": Task(
                name="hashcat_md5",
                description="Hashcat MD5 cracking",
                command="hashcat -m 0 -a 0 {file} /usr/share/wordlists/rockyou.txt",
                requires_file=True,
                category="cracking"
            ),

            # File Analysis
            "binwalk_extract": Task(
                name="binwalk_extract",
                description="Extract embedded files with binwalk",
                command="binwalk -e {file}",
                requires_file=True,
                category="forensics"
            ),
            "exiftool": Task(
                name="exiftool",
                description="Extract metadata with exiftool",
                command="exiftool {file}",
                requires_file=True,
                category="forensics"
            ),
            "strings": Task(
                name="strings",
                description="Extract strings from file",
                command="strings {file}",
                requires_file=True,
                category="forensics"
            ),
            "file_type": Task(
                name="file_type",
                description="Identify file type",
                command="file {file}",
                requires_file=True,
                category="forensics"
            ),

            # Steganography
            "steghide_extract": Task(
                name="steghide_extract",
                description="Extract with steghide (empty password)",
                command="steghide extract -sf {file} -p ''",
                requires_file=True,
                category="stego"
            ),
            "zsteg": Task(
                name="zsteg",
                description="PNG/BMP steganography analyzer",
                command="zsteg -a {file}",
                requires_file=True,
                category="stego"
            ),

            # Network
            "tcpdump_capture": Task(
                name="tcpdump_capture",
                description="Capture network traffic",
                command="tcpdump -i any -w capture.pcap",
                category="network",
                dangerous=True
            ),

            # Reverse Engineering
            "objdump": Task(
                name="objdump",
                description="Disassemble binary",
                command="objdump -d {file}",
                requires_file=True,
                category="reversing"
            ),
            "readelf": Task(
                name="readelf",
                description="ELF file information",
                command="readelf -a {file}",
                requires_file=True,
                category="reversing"
            ),
        }

    def get_available_tasks(self, category: str = None) -> List[Task]:
        """Get list of available tasks, optionally filtered by category"""
        tasks = list(self._builtin_tasks.values())
        if category:
            tasks = [t for t in tasks if t.category == category]
        return tasks

    def get_categories(self) -> List[str]:
        """Get list of task categories"""
        categories = set(t.category for t in self._builtin_tasks.values())
        return sorted(categories)

    async def run_task(
        self,
        task_name: str,
        target: str = None,
        file_path: str = None,
        timeout: int = 300,
        **kwargs
    ) -> TaskResult:
        """Run a task by name"""
        import time

        if task_name not in self._builtin_tasks:
            return TaskResult(
                task_name=task_name,
                status=TaskStatus.FAILED,
                error=f"Unknown task: {task_name}"
            )

        task = self._builtin_tasks[task_name]

        # Validate requirements
        if task.requires_target and not target:
            return TaskResult(
                task_name=task_name,
                status=TaskStatus.FAILED,
                error="Task requires a target"
            )

        if task.requires_file and not file_path:
            return TaskResult(
                task_name=task_name,
                status=TaskStatus.FAILED,
                error="Task requires a file path"
            )

        # Build command
        command = task.command
        if target:
            command = command.replace("{target}", target)
        if file_path:
            command = command.replace("{file}", file_path)

        self.logger.info(f"Running task: {task_name}", category=LogCategory.TEST, target=target or file_path)
        self.logger.debug(f"Command: {command}", category=LogCategory.TEST)

        start_time = time.time()

        try:
            result = await self.run_command(command, timeout=timeout)
            result.task_name = task_name
            result.duration = time.time() - start_time

            self.results.append(result)
            return result

        except Exception as e:
            result = TaskResult(
                task_name=task_name,
                status=TaskStatus.FAILED,
                error=str(e),
                duration=time.time() - start_time
            )
            self.results.append(result)
            return result

    async def run_command(
        self,
        command: str,
        timeout: int = 300,
        shell: bool = True
    ) -> TaskResult:
        """Run a shell command"""
        self.logger.info(f"Executing: {command}", category=LogCategory.TEST)

        try:
            if shell:
                process = await asyncio.create_subprocess_shell(
                    command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
            else:
                args = shlex.split(command)
                process = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            return TaskResult(
                task_name=command[:50],
                status=TaskStatus.COMPLETED if process.returncode == 0 else TaskStatus.FAILED,
                output=stdout.decode('utf-8', errors='replace'),
                error=stderr.decode('utf-8', errors='replace'),
                return_code=process.returncode
            )

        except asyncio.TimeoutError:
            return TaskResult(
                task_name=command[:50],
                status=TaskStatus.FAILED,
                error=f"Command timed out after {timeout}s"
            )
        except Exception as e:
            return TaskResult(
                task_name=command[:50],
                status=TaskStatus.FAILED,
                error=str(e)
            )

    async def run_parallel_tasks(
        self,
        tasks: List[Dict[str, Any]],
        max_concurrent: int = 5
    ) -> List[TaskResult]:
        """Run multiple tasks in parallel"""
        semaphore = asyncio.Semaphore(max_concurrent)

        async def run_with_semaphore(task_spec):
            async with semaphore:
                return await self.run_task(**task_spec)

        results = await asyncio.gather(
            *[run_with_semaphore(task) for task in tasks],
            return_exceptions=True
        )

        return [r if isinstance(r, TaskResult) else TaskResult(
            task_name="unknown",
            status=TaskStatus.FAILED,
            error=str(r)
        ) for r in results]

    def add_custom_task(self, task: Task):
        """Add a custom task"""
        self._builtin_tasks[task.name] = task

    def get_task_history(self) -> List[TaskResult]:
        """Get history of task results"""
        return self.results

    async def run_workflow(
        self,
        workflow_name: str,
        target: str = None,
        file_path: str = None
    ) -> List[TaskResult]:
        """Run a predefined workflow (sequence of tasks)"""
        workflows = {
            "web_recon": [
                {"task_name": "nmap_quick"},
                {"task_name": "whatweb"},
                {"task_name": "gobuster"},
                {"task_name": "nikto"},
            ],
            "file_analysis": [
                {"task_name": "file_type"},
                {"task_name": "strings"},
                {"task_name": "exiftool"},
                {"task_name": "binwalk_extract"},
            ],
            "stego_analysis": [
                {"task_name": "file_type"},
                {"task_name": "exiftool"},
                {"task_name": "strings"},
                {"task_name": "zsteg"},
                {"task_name": "steghide_extract"},
            ],
        }

        if workflow_name not in workflows:
            return [TaskResult(
                task_name=workflow_name,
                status=TaskStatus.FAILED,
                error=f"Unknown workflow: {workflow_name}"
            )]

        results = []
        for task_spec in workflows[workflow_name]:
            task_spec["target"] = target
            task_spec["file_path"] = file_path
            result = await self.run_task(**task_spec)
            results.append(result)

            # Stop on critical failure
            if result.status == TaskStatus.FAILED and result.return_code != 0:
                self.logger.warning(f"Workflow stopped due to task failure: {result.task_name}")
                break

        return results
