#!/usr/bin/env python3
"""
CTF Helper - Multi-AI Powered CTF Challenge Solver
Main entry point and application controller.
"""

import asyncio
import sys
import os
from pathlib import Path
from typing import Optional, Dict, Any
import click
from rich.console import Console

# Ensure src directory is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import get_config, set_config, CTFConfig
from logger import get_logger, set_logger, CTFLogger, LogCategory
from ui import CTFInterface
from crawler import CTFCrawler
from task_runner import TaskRunner, TaskStatus
from ai_providers import AIOrchestrator, AIProvider
from analyzers import WebAnalyzer, CryptoAnalyzer, ForensicsAnalyzer, SteganographyAnalyzer, SageMathAnalyzer


class CTFHelper:
    """
    Main CTF Helper application.
    Coordinates all modules and handles user interaction.
    """

    def __init__(self):
        # Initialize configuration
        self.config = get_config()

        # Create necessary directories
        Path("logs").mkdir(exist_ok=True)
        Path("sessions").mkdir(exist_ok=True)
        Path("results").mkdir(exist_ok=True)

        # Initialize components
        self.logger = CTFLogger()
        set_logger(self.logger)

        self.ui = CTFInterface()
        self.crawler = CTFCrawler()
        self.task_runner = TaskRunner()
        self.ai = AIOrchestrator()

        # Initialize analyzers
        self.analyzers = {
            "web": WebAnalyzer(),
            "crypto": CryptoAnalyzer(),
            "forensics": ForensicsAnalyzer(),
            "stego": SteganographyAnalyzer(),
            "sage": SageMathAnalyzer(),
        }

        self.console = Console()
        self.current_target: Optional[str] = None
        self.current_data: Dict[str, Any] = {}

    async def run(self):
        """Main application loop"""
        self.ui.display_banner()
        self.logger.info("CTF Helper started", category=LogCategory.GENERAL)

        # Show available AI providers
        available_ai = self.ai.get_available_providers()
        if available_ai:
            self.ui.display_info(f"Available AI providers: {', '.join(p.value for p in available_ai)}")
        else:
            self.ui.display_warning("No AI providers configured. Set API keys in .env file.")

        try:
            while True:
                choice = self.ui.display_main_menu()

                if choice == "q" or choice == "0":
                    break
                elif choice == "1":
                    await self._scan_target()
                elif choice == "2":
                    await self._analyze_file()
                elif choice == "3":
                    await self._crypto_tools()
                elif choice == "4":
                    await self._web_attacks()
                elif choice == "5":
                    await self._ai_consult()
                elif choice == "6":
                    await self._run_task()
                elif choice == "7":
                    self._view_results()
                elif choice == "8":
                    await self._settings()

        except KeyboardInterrupt:
            self.console.print("\n[yellow]Interrupted by user[/yellow]")
        finally:
            self._cleanup()

    async def _scan_target(self):
        """Scan a website or IP target"""
        target = self.ui.prompt_target("Enter target URL or IP")
        if not target:
            return

        self.current_target = target
        self.logger.info(f"Starting scan of {target}", category=LogCategory.CRAWLER, target=target)

        # Ask what type of scan
        self.console.print("\n[bold]Scan Options:[/bold]")
        self.console.print("  [1] Quick scan (crawl + basic tests)")
        self.console.print("  [2] Full scan (all analyzers)")
        self.console.print("  [3] Crawl only")
        self.console.print("  [4] Specific tests")

        scan_type = self.ui.prompt_choice("Select scan type", ["1", "2", "3", "4"], default="1")

        if scan_type == "3":
            # Crawl only
            await self._crawl_target(target)
        elif scan_type == "4":
            # Specific tests
            test_name = self.ui.display_analyzer_menu("web")
            if test_name and test_name != "back":
                await self._run_analyzer_test("web", test_name, target)
        else:
            # Quick or full scan
            await self._crawl_target(target)

            if scan_type == "1":
                # Quick scan - basic web tests
                self.ui.display_info("Running quick security tests...")
                await self._run_quick_scan(target)
            else:
                # Full scan - all analyzers
                self.ui.display_info("Running comprehensive security tests...")
                await self._run_full_scan(target)

        # Ask if user wants AI analysis
        if self.ui.confirm("Would you like AI analysis of the findings?"):
            await self._ai_analyze_results()

    async def _crawl_target(self, target: str):
        """Crawl a target and display results"""
        self.ui.display_info(f"Crawling {target}...")

        result = await self.ui.show_progress(
            f"Crawling {target}...",
            lambda: self.crawler.crawl(target)
        )

        self.current_data["crawl"] = result
        attack_surface = self.crawler.get_attack_surface()
        self.current_data["attack_surface"] = attack_surface

        self.ui.display_crawl_results(attack_surface)
        self.ui.add_to_history("crawl", target, len(attack_surface.get("interesting_files", [])))

    async def _run_quick_scan(self, target: str):
        """Run quick security scan"""
        web_analyzer = self.analyzers["web"]

        # Run key tests
        tests = ["headers", "robots", "sqli", "xss", "lfi"]

        for test in tests:
            self.ui.display_info(f"Running {test} test...")
            result = await web_analyzer.run_test(
                test, target,
                forms=self.current_data.get("attack_surface", {}).get("forms", [])
            )
            if result.findings:
                self.ui.display_results(result)
                self.current_data[f"test_{test}"] = result

    async def _run_full_scan(self, target: str):
        """Run full security scan with all analyzers"""
        web_analyzer = self.analyzers["web"]

        result = await self.ui.show_progress(
            "Running comprehensive web analysis...",
            lambda: web_analyzer.analyze(
                target,
                {"forms": self.current_data.get("attack_surface", {}).get("forms", [])}
            )
        )

        self.ui.display_results(result)
        self.current_data["full_scan"] = result
        self.ui.add_to_history("full_scan", target, len(result.findings))

    async def _run_analyzer_test(self, analyzer_name: str, test_name: str, target: str):
        """Run a specific analyzer test"""
        if analyzer_name not in self.analyzers:
            self.ui.display_error(f"Unknown analyzer: {analyzer_name}")
            return

        analyzer = self.analyzers[analyzer_name]

        result = await self.ui.show_progress(
            f"Running {test_name}...",
            lambda: analyzer.run_test(test_name, target)
        )

        self.ui.display_results(result)
        self.ui.add_to_history(f"{analyzer_name}:{test_name}", target, len(result.findings))

    async def _analyze_file(self):
        """Analyze a file for forensics/steganography"""
        file_path = self.ui.prompt_file("Enter file path")

        if not Path(file_path).exists():
            self.ui.display_error(f"File not found: {file_path}")
            return

        self.console.print("\n[bold]Analysis Options:[/bold]")
        self.console.print("  [1] Auto-detect (forensics + stego)")
        self.console.print("  [2] Forensics only")
        self.console.print("  [3] Steganography only")
        self.console.print("  [4] Specific test")

        choice = self.ui.prompt_choice("Select option", ["1", "2", "3", "4"], default="1")

        if choice == "1":
            # Run both
            for analyzer_name in ["forensics", "stego"]:
                self.ui.display_info(f"Running {analyzer_name} analysis...")
                result = await self.ui.show_progress(
                    f"Analyzing with {analyzer_name}...",
                    lambda an=analyzer_name: self.analyzers[an].analyze(file_path)
                )
                self.ui.display_results(result)

        elif choice == "2":
            result = await self.ui.show_progress(
                "Running forensics analysis...",
                lambda: self.analyzers["forensics"].analyze(file_path)
            )
            self.ui.display_results(result)

        elif choice == "3":
            result = await self.ui.show_progress(
                "Running steganography analysis...",
                lambda: self.analyzers["stego"].analyze(file_path)
            )
            self.ui.display_results(result)

        elif choice == "4":
            self.console.print("\n[bold]Available analyzers:[/bold]")
            self.console.print("  [1] forensics")
            self.console.print("  [2] stego")

            an_choice = self.ui.prompt_choice("Select analyzer", ["1", "2"])
            analyzer_name = "forensics" if an_choice == "1" else "stego"

            test_name = self.ui.display_analyzer_menu(analyzer_name)
            if test_name and test_name != "back":
                await self._run_analyzer_test(analyzer_name, test_name, file_path)

        self.ui.add_to_history("file_analysis", file_path)

    async def _crypto_tools(self):
        """Cryptography analysis tools"""
        self.console.print("\n[bold]Cryptography Tools:[/bold]")
        self.console.print("  [1] Identify encoding/cipher")
        self.console.print("  [2] Decode (Base64, Hex, etc.)")
        self.console.print("  [3] Crack cipher (Caesar, ROT13, etc.)")
        self.console.print("  [4] Hash identification")
        self.console.print("  [5] Hash cracking")
        self.console.print("  [6] Full crypto analysis")
        self.console.print("  [7] [cyan]SageMath Tools (RSA, ECC, Lattice)[/cyan]")

        choice = self.ui.prompt_choice("Select option", ["1", "2", "3", "4", "5", "6", "7"], default="1")

        if choice == "7":
            await self._sage_tools()
            return

        text = self.ui.prompt_text("Enter text/ciphertext to analyze")
        if not text:
            return

        crypto_analyzer = self.analyzers["crypto"]

        test_map = {
            "1": "identify",
            "2": "decode_base64",  # Will also try hex
            "3": "caesar",
            "4": "hash_identify",
            "5": "hash_crack",
            "6": "full",
        }

        test_name = test_map.get(choice, "identify")

        result = await self.ui.show_progress(
            f"Running {test_name}...",
            lambda: crypto_analyzer.run_test(test_name, text)
        )

        self.ui.display_results(result)
        self.ui.add_to_history(f"crypto:{test_name}", text[:30])

    async def _sage_tools(self):
        """SageMath-powered advanced crypto tools"""
        sage_analyzer = self.analyzers["sage"]

        # Check if Sage is available
        if not sage_analyzer.is_sage_available():
            self.ui.display_error("SageMath is not installed or not found in PATH")
            self.console.print("\n[bold]Installation Instructions:[/bold]")
            self.console.print("  macOS:  brew install --cask sage")
            self.console.print("  Ubuntu: sudo apt install sagemath")
            self.console.print("  Other:  https://www.sagemath.org/download.html")
            return

        self.console.print("\n[bold cyan]SageMath Crypto Tools[/bold cyan]")
        self.console.print("\n[bold]RSA Attacks:[/bold]")
        self.console.print("  [1] Factor RSA modulus")
        self.console.print("  [2] Wiener's attack (small d)")
        self.console.print("  [3] Boneh-Durfee attack")
        self.console.print("  [4] Hastad's broadcast attack")
        self.console.print("  [5] Franklin-Reiter (related messages)")
        self.console.print("  [6] Common modulus attack")
        self.console.print("\n[bold]ECC Attacks:[/bold]")
        self.console.print("  [7] Pohlig-Hellman (smooth order)")
        self.console.print("  [8] Smart's attack (anomalous curves)")
        self.console.print("  [9] MOV attack")
        self.console.print("\n[bold]Lattice & Number Theory:[/bold]")
        self.console.print("  [10] LLL reduction")
        self.console.print("  [11] Knapsack attack")
        self.console.print("  [12] Factor integer")
        self.console.print("  [13] Discrete logarithm")
        self.console.print("  [14] Chinese Remainder Theorem")
        self.console.print("  [15] Polynomial roots mod n")
        self.console.print("\n  [0] Back")

        choice = self.ui.prompt_choice(
            "Select attack",
            [str(i) for i in range(16)],
            default="1"
        )

        if choice == "0":
            return

        # Map choices to test names and parameter requirements
        test_configs = {
            "1": ("rsa_factor", ["n"]),
            "2": ("rsa_wiener", ["n", "e"]),
            "3": ("rsa_boneh_durfee", ["n", "e"]),
            "4": ("rsa_hastad", ["ciphertexts", "e"]),
            "5": ("rsa_franklin_reiter", ["n", "e", "c1", "c2", "b"]),
            "6": ("rsa_common_modulus", ["n", "e1", "e2", "c1", "c2"]),
            "7": ("ecc_pohlig_hellman", ["p", "a", "b", "Gx", "Gy", "Px", "Py"]),
            "8": ("ecc_smart", ["p", "a", "b", "Gx", "Gy", "Px", "Py"]),
            "9": ("ecc_mov", []),
            "10": ("lll_reduce", ["matrix"]),
            "11": ("knapsack", ["weights", "target_sum"]),
            "12": ("factor", ["n"]),
            "13": ("discrete_log", ["g", "h", "p"]),
            "14": ("crt", ["remainders", "moduli"]),
            "15": ("polynomial_roots", ["coefficients", "n"]),
        }

        if choice not in test_configs:
            self.ui.display_error("Invalid choice")
            return

        test_name, required_params = test_configs[choice]

        # Collect parameters
        params = {}
        self.console.print(f"\n[bold]Enter parameters for {test_name}:[/bold]")

        for param in required_params:
            if param in ["ciphertexts", "matrix", "weights", "remainders", "moduli", "coefficients"]:
                # List/array parameters
                self.console.print(f"[dim]Enter {param} as Python list, e.g., [1, 2, 3] or [[1,2],[3,4]][/dim]")
                value = self.ui.prompt_text(f"{param}")
                if value:
                    try:
                        import ast
                        params[param] = ast.literal_eval(value)
                    except:
                        self.ui.display_error(f"Invalid format for {param}")
                        return
            else:
                # Single value parameters
                value = self.ui.prompt_text(f"{param}")
                if value:
                    try:
                        params[param] = int(value)
                    except ValueError:
                        params[param] = value

        # Run the test
        result = await self.ui.show_progress(
            f"Running {test_name} with SageMath...",
            lambda: sage_analyzer.run_test(test_name, str(params), **params)
        )

        self.ui.display_results(result)
        self.ui.add_to_history(f"sage:{test_name}", str(params)[:30])

    async def _web_attacks(self):
        """Manual web attack testing"""
        target = self.ui.prompt_target("Enter target URL")
        if not target:
            return

        test_name = self.ui.display_analyzer_menu("web")
        if test_name and test_name != "back":
            await self._run_analyzer_test("web", test_name, target)

    async def _ai_consult(self):
        """Consult AI about a challenge"""
        self.console.print("\n[bold]AI Consultation Options:[/bold]")
        self.console.print("  [1] Analyze current findings")
        self.console.print("  [2] Ask about a specific challenge")
        self.console.print("  [3] Get help with a technique")
        self.console.print("  [4] Choose specific AI provider")

        choice = self.ui.prompt_choice("Select option", ["1", "2", "3", "4"], default="2")

        if choice == "1":
            await self._ai_analyze_results()
        elif choice == "4":
            await self._ai_specific_provider()
        else:
            # Free-form question
            question = self.ui.prompt_text("Enter your question or paste challenge description")
            if not question:
                return

            context = {}
            if self.current_target:
                context["url"] = self.current_target
            if self.current_data.get("attack_surface"):
                context["findings"] = str(self.current_data["attack_surface"])[:500]

            response = await self.ui.show_progress(
                "Consulting AI...",
                lambda: self.ai.query(question, context=context)
            )

            if response.success:
                self.ui.display_ai_response(response.content, response.provider.value)
            else:
                self.ui.display_error(f"AI query failed: {response.error}")

    async def _ai_analyze_results(self):
        """Have AI analyze current results"""
        if not self.current_data:
            self.ui.display_warning("No results to analyze. Run a scan first.")
            return

        # Build context from current data
        context = {"url": self.current_target}

        findings_summary = []
        for key, value in self.current_data.items():
            if hasattr(value, "findings"):
                for f in value.findings:
                    findings_summary.append(f"{f.title}: {f.description}")
            elif key == "attack_surface":
                findings_summary.append(f"Attack surface: {len(value.get('forms', []))} forms, "
                                       f"{len(value.get('interesting_files', []))} interesting files")

        context["findings"] = "\n".join(findings_summary)

        prompt = f"""
Analyze these CTF findings and provide:
1. Most likely vulnerability/challenge type
2. Specific exploitation steps
3. Tools to use
4. Expected flag location

Findings:
{context['findings'][:2000]}
"""

        response = await self.ui.show_progress(
            "Getting AI analysis...",
            lambda: self.ai.query(prompt, context=context)
        )

        if response.success:
            self.ui.display_ai_response(response.content, response.provider.value)
        else:
            self.ui.display_error(f"AI analysis failed: {response.error}")

    async def _ai_specific_provider(self):
        """Query a specific AI provider"""
        available = self.ai.get_available_providers()

        if not available:
            self.ui.display_error("No AI providers available. Configure API keys in .env")
            return

        self.console.print("\n[bold]Available Providers:[/bold]")
        for i, provider in enumerate(available, 1):
            self.console.print(f"  [{i}] {provider.value}")

        choice = self.ui.prompt_choice(
            "Select provider",
            [str(i) for i in range(1, len(available) + 1)]
        )

        provider = available[int(choice) - 1]
        question = self.ui.prompt_text("Enter your question")

        if question:
            response = await self.ui.show_progress(
                f"Querying {provider.value}...",
                lambda: self.ai.query(question, provider=provider, fallback=False)
            )

            if response.success:
                self.ui.display_ai_response(response.content, provider.value)
            else:
                self.ui.display_error(f"Query failed: {response.error}")

    async def _run_task(self):
        """Run custom tasks or commands"""
        self.console.print("\n[bold]Task Runner Options:[/bold]")
        self.console.print("  [1] Run built-in task")
        self.console.print("  [2] Run custom command")
        self.console.print("  [3] Run workflow")

        choice = self.ui.prompt_choice("Select option", ["1", "2", "3"], default="1")

        if choice == "1":
            await self._run_builtin_task()
        elif choice == "2":
            await self._run_custom_command()
        elif choice == "3":
            await self._run_workflow()

    async def _run_builtin_task(self):
        """Run a built-in task"""
        categories = self.task_runner.get_categories()

        self.console.print("\n[bold]Task Categories:[/bold]")
        for i, cat in enumerate(categories, 1):
            self.console.print(f"  [{i}] {cat}")

        cat_choice = self.ui.prompt_choice("Select category", [str(i) for i in range(1, len(categories) + 1)])
        category = categories[int(cat_choice) - 1]

        tasks = self.task_runner.get_available_tasks(category)

        self.console.print(f"\n[bold]{category.upper()} Tasks:[/bold]")
        for i, task in enumerate(tasks, 1):
            self.console.print(f"  [{i}] {task.name}: {task.description}")

        task_choice = self.ui.prompt_choice("Select task", [str(i) for i in range(1, len(tasks) + 1)])
        task = tasks[int(task_choice) - 1]

        # Get required inputs
        target = None
        file_path = None

        if task.requires_target:
            target = self.ui.prompt_target() or self.current_target
        if task.requires_file:
            file_path = self.ui.prompt_file()

        if task.dangerous:
            if not self.ui.confirm(f"This task ({task.name}) may be dangerous. Continue?"):
                return

        result = await self.ui.show_progress(
            f"Running {task.name}...",
            lambda: self.task_runner.run_task(task.name, target=target, file_path=file_path)
        )

        self._display_task_result(result)

    async def _run_custom_command(self):
        """Run a custom shell command"""
        command, confirm = self.ui.display_task_menu()

        if command and confirm:
            result = await self.ui.show_progress(
                f"Executing command...",
                lambda: self.task_runner.run_command(command)
            )
            self._display_task_result(result)

    async def _run_workflow(self):
        """Run a predefined workflow"""
        self.console.print("\n[bold]Available Workflows:[/bold]")
        self.console.print("  [1] web_recon - Full web reconnaissance")
        self.console.print("  [2] file_analysis - Comprehensive file analysis")
        self.console.print("  [3] stego_analysis - Steganography workflow")

        choice = self.ui.prompt_choice("Select workflow", ["1", "2", "3"])

        workflows = ["web_recon", "file_analysis", "stego_analysis"]
        workflow = workflows[int(choice) - 1]

        target = None
        file_path = None

        if workflow == "web_recon":
            target = self.ui.prompt_target()
        else:
            file_path = self.ui.prompt_file()

        results = await self.ui.show_progress(
            f"Running {workflow} workflow...",
            lambda: self.task_runner.run_workflow(workflow, target=target, file_path=file_path)
        )

        for result in results:
            self._display_task_result(result)

    def _display_task_result(self, result):
        """Display task execution result"""
        if result.status == TaskStatus.COMPLETED:
            self.ui.display_success(f"Task {result.task_name} completed")
            if result.output:
                self.console.print(f"\n[bold]Output:[/bold]")
                # Limit output display
                output_lines = result.output.split('\n')[:50]
                self.console.print('\n'.join(output_lines))
                if len(result.output.split('\n')) > 50:
                    self.console.print(f"[dim]... ({len(result.output.split(chr(10))) - 50} more lines)[/dim]")
        else:
            self.ui.display_error(f"Task failed: {result.error}")
            if result.output:
                self.console.print(f"[dim]Partial output: {result.output[:500]}[/dim]")

    def _view_results(self):
        """View previous results"""
        self.console.print("\n[bold]Results Options:[/bold]")
        self.console.print("  [1] View session history")
        self.console.print("  [2] View test results summary")
        self.console.print("  [3] View all findings")
        self.console.print("  [4] Export session log")

        choice = self.ui.prompt_choice("Select option", ["1", "2", "3", "4"], default="1")

        if choice == "1":
            self.ui.display_history()
        elif choice == "2":
            self.logger.display_results_summary()
        elif choice == "3":
            self.logger.display_findings()
        elif choice == "4":
            path = self.logger.export_session()
            self.ui.display_success(f"Session exported to {path}")

    async def _settings(self):
        """Configure settings"""
        choice = self.ui.display_settings_menu()

        if choice == "1":
            # Change AI provider
            available = self.ai.get_available_providers()
            if available:
                self.console.print("\n[bold]Available Providers:[/bold]")
                for i, p in enumerate(available, 1):
                    self.console.print(f"  [{i}] {p.value}")

                p_choice = self.ui.prompt_choice("Select provider", [str(i) for i in range(1, len(available) + 1)])
                new_provider = available[int(p_choice) - 1].value
                self.config.ai.preferred_provider = new_provider
                self.ui.display_success(f"Preferred provider set to {new_provider}")
            else:
                self.ui.display_warning("No AI providers available")

        elif choice == "2":
            # Crawler settings
            depth = self.ui.prompt_text(f"Max crawl depth (current: {self.config.crawler.max_depth})")
            if depth.isdigit():
                self.config.crawler.max_depth = int(depth)

            pages = self.ui.prompt_text(f"Max pages (current: {self.config.crawler.max_pages})")
            if pages.isdigit():
                self.config.crawler.max_pages = int(pages)

            self.ui.display_success("Crawler settings updated")

        elif choice == "3":
            # Log level
            levels = ["DEBUG", "INFO", "WARNING", "ERROR"]
            self.console.print(f"\nCurrent level: {self.config.logging.log_level}")
            for i, level in enumerate(levels, 1):
                self.console.print(f"  [{i}] {level}")

            l_choice = self.ui.prompt_choice("Select level", [str(i) for i in range(1, 5)])
            self.config.logging.log_level = levels[int(l_choice) - 1]
            self.ui.display_success(f"Log level set to {self.config.logging.log_level}")

        elif choice == "4":
            # Export config
            config_path = Path("ctf_config.yaml")
            self.config.save_to_yaml(config_path)
            self.ui.display_success(f"Configuration saved to {config_path}")

    def _cleanup(self):
        """Cleanup on exit"""
        self.logger.info("CTF Helper shutting down", category=LogCategory.GENERAL)
        self.logger.export_session()
        self.console.print("\n[bold green]Session saved. Goodbye![/bold green]")


# CLI Entry Points
@click.group(invoke_without_command=True)
@click.option('--target', '-t', help='Target URL or IP')
@click.option('--file', '-f', help='File to analyze')
@click.option('--quick', is_flag=True, help='Run quick scan')
@click.pass_context
def cli(ctx, target, file, quick):
    """CTF Helper - Multi-AI Powered CTF Challenge Solver"""
    if ctx.invoked_subcommand is None:
        # Run interactive mode
        helper = CTFHelper()
        asyncio.run(helper.run())


@cli.command()
@click.argument('target')
@click.option('--full', is_flag=True, help='Run full scan')
def scan(target, full):
    """Scan a target URL or IP"""
    async def run_scan():
        helper = CTFHelper()
        helper.ui.display_banner()
        helper.current_target = target

        await helper._crawl_target(target)

        if full:
            await helper._run_full_scan(target)
        else:
            await helper._run_quick_scan(target)

        helper._cleanup()

    asyncio.run(run_scan())


@cli.command()
@click.argument('file_path')
@click.option('--type', '-t', type=click.Choice(['forensics', 'stego', 'auto']), default='auto')
def analyze(file_path, type):
    """Analyze a file"""
    async def run_analysis():
        helper = CTFHelper()
        helper.ui.display_banner()

        if type == 'auto' or type == 'forensics':
            result = await helper.analyzers["forensics"].analyze(file_path)
            helper.ui.display_results(result)

        if type == 'auto' or type == 'stego':
            result = await helper.analyzers["stego"].analyze(file_path)
            helper.ui.display_results(result)

        helper._cleanup()

    asyncio.run(run_analysis())


@cli.command()
@click.argument('text')
def decode(text):
    """Decode/crack encrypted text"""
    async def run_decode():
        helper = CTFHelper()
        result = await helper.analyzers["crypto"].analyze(text)
        helper.ui.display_results(result)

    asyncio.run(run_decode())


@cli.command()
@click.argument('question')
@click.option('--provider', '-p', type=click.Choice(['claude', 'openai', 'gemini', 'perplexity', 'local']))
def ask(question, provider):
    """Ask AI about a CTF challenge"""
    async def run_ask():
        helper = CTFHelper()
        ai_provider = AIProvider(provider) if provider else None

        response = await helper.ai.query(question, provider=ai_provider)

        if response.success:
            helper.ui.display_ai_response(response.content, response.provider.value)
        else:
            helper.ui.display_error(f"AI query failed: {response.error}")

    asyncio.run(run_ask())


@cli.command()
@click.argument('attack')
@click.option('--n', type=int, help='RSA modulus or prime field')
@click.option('--e', type=int, help='RSA public exponent')
@click.option('--c', type=int, help='Ciphertext')
@click.option('--p', type=int, help='Prime p or curve parameter')
@click.option('--q', type=int, help='Prime q')
@click.option('--a', type=int, help='Curve parameter a')
@click.option('--b', type=int, help='Curve parameter b')
@click.option('--g', type=int, help='Generator or base')
@click.option('--h', type=int, help='Target value h = g^x')
def sage(attack, **kwargs):
    """Run SageMath crypto attacks

    Available attacks:
    - rsa_factor: Factor RSA modulus (--n)
    - rsa_wiener: Wiener's attack (--n, --e)
    - factor: Factor integer (--n)
    - discrete_log: Compute discrete log (--g, --h, --p)
    """
    async def run_sage():
        helper = CTFHelper()
        sage_analyzer = helper.analyzers["sage"]

        if not sage_analyzer.is_sage_available():
            helper.ui.display_error("SageMath not installed")
            return

        # Filter out None values
        params = {k: v for k, v in kwargs.items() if v is not None}

        helper.ui.display_info(f"Running {attack} with SageMath...")
        result = await sage_analyzer.run_test(attack, str(params), **params)
        helper.ui.display_results(result)

    asyncio.run(run_sage())


@cli.command()
def sage_check():
    """Check if SageMath is installed and available"""
    helper = CTFHelper()
    sage_analyzer = helper.analyzers["sage"]

    if sage_analyzer.is_sage_available():
        helper.ui.display_success(f"SageMath found at: {sage_analyzer._sage_path}")

        # Show available attacks
        helper.console.print("\n[bold]Available SageMath Attacks:[/bold]")
        tests = sage_analyzer.get_tests()
        for test in tests:
            helper.console.print(f"  • {test['name']}: {test['description']}")
    else:
        helper.ui.display_error("SageMath not found")
        helper.console.print("\n[bold]Installation:[/bold]")
        helper.console.print("  macOS:  brew install --cask sage")
        helper.console.print("  Ubuntu: sudo apt install sagemath")
        helper.console.print("  Other:  https://www.sagemath.org/download.html")


if __name__ == "__main__":
    cli()
