#!/usr/bin/env python3
"""
CTF White Paper Generator
Generates detailed technical white papers from CTF challenge solutions.
Useful for educational purposes and knowledge sharing.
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
from rich.progress import Progress, SpinnerColumn, TextColumn

# Add parent src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

try:
    from ai_providers import AIOrchestrator
except ImportError:
    AIOrchestrator = None

console = Console()


@dataclass
class VulnerabilityAnalysis:
    """Detailed vulnerability analysis for white paper"""
    vuln_type: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_component: str = ""
    root_cause: str = ""
    technical_details: str = ""
    exploitation_technique: str = ""
    impact: str = ""
    mitigation: str = ""
    references: List[str] = field(default_factory=list)


@dataclass
class WhitePaperContent:
    """Structure for a technical white paper"""
    title: str
    subtitle: str
    authors: List[str]
    abstract: str
    challenge_context: str
    vulnerability_analysis: VulnerabilityAnalysis
    methodology: str
    proof_of_concept: str
    code_samples: Dict[str, str]
    lessons_learned: List[str]
    recommendations: List[str]
    conclusion: str
    references: List[str]
    appendix: Dict[str, str] = field(default_factory=dict)


VULNERABILITY_TYPES = {
    "sqli": {
        "name": "SQL Injection",
        "cwe": "CWE-89",
        "description": "SQL injection vulnerabilities allow attackers to interfere with database queries.",
    },
    "xss": {
        "name": "Cross-Site Scripting (XSS)",
        "cwe": "CWE-79",
        "description": "XSS vulnerabilities allow attackers to inject malicious scripts into web pages.",
    },
    "lfi": {
        "name": "Local File Inclusion",
        "cwe": "CWE-98",
        "description": "LFI vulnerabilities allow attackers to include files from the local server.",
    },
    "rce": {
        "name": "Remote Code Execution",
        "cwe": "CWE-94",
        "description": "RCE vulnerabilities allow attackers to execute arbitrary code on the target system.",
    },
    "ssti": {
        "name": "Server-Side Template Injection",
        "cwe": "CWE-1336",
        "description": "SSTI vulnerabilities allow attackers to inject template directives.",
    },
    "deserialization": {
        "name": "Insecure Deserialization",
        "cwe": "CWE-502",
        "description": "Deserialization vulnerabilities allow attackers to manipulate serialized objects.",
    },
    "ssrf": {
        "name": "Server-Side Request Forgery",
        "cwe": "CWE-918",
        "description": "SSRF vulnerabilities allow attackers to make server-side requests to arbitrary URLs.",
    },
    "xxe": {
        "name": "XML External Entity Injection",
        "cwe": "CWE-611",
        "description": "XXE vulnerabilities allow attackers to interfere with XML processing.",
    },
    "idor": {
        "name": "Insecure Direct Object Reference",
        "cwe": "CWE-639",
        "description": "IDOR vulnerabilities allow unauthorized access to resources via direct references.",
    },
    "buffer_overflow": {
        "name": "Buffer Overflow",
        "cwe": "CWE-120",
        "description": "Buffer overflow vulnerabilities allow memory corruption and code execution.",
    },
    "format_string": {
        "name": "Format String Vulnerability",
        "cwe": "CWE-134",
        "description": "Format string vulnerabilities allow memory reading/writing via format specifiers.",
    },
    "crypto_weak": {
        "name": "Weak Cryptographic Implementation",
        "cwe": "CWE-327",
        "description": "Use of broken or weak cryptographic algorithms.",
    },
    "race_condition": {
        "name": "Race Condition",
        "cwe": "CWE-362",
        "description": "Race conditions allow exploitation of timing-dependent code.",
    },
}


class WhitePaperGenerator:
    """Generates technical white papers from CTF solutions"""

    def __init__(self):
        self.output_dir = Path(__file__).parent.parent / "whitepapers"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.ai = AIOrchestrator() if AIOrchestrator else None

    def generate_markdown(self, paper: WhitePaperContent) -> str:
        """Generate markdown white paper"""
        md = f"""# {paper.title}

## {paper.subtitle}

**Authors:** {', '.join(paper.authors)}
**Date:** {datetime.now().strftime('%B %d, %Y')}
**Classification:** Educational / CTF Analysis

---

## Abstract

{paper.abstract}

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Challenge Context](#2-challenge-context)
3. [Vulnerability Analysis](#3-vulnerability-analysis)
4. [Methodology](#4-methodology)
5. [Proof of Concept](#5-proof-of-concept)
6. [Lessons Learned](#6-lessons-learned)
7. [Recommendations](#7-recommendations)
8. [Conclusion](#8-conclusion)
9. [References](#9-references)
10. [Appendix](#10-appendix)

---

## 1. Introduction

This white paper documents the analysis and exploitation of a security vulnerability discovered during a Capture The Flag (CTF) competition. The goal is to provide educational insight into the vulnerability class, exploitation techniques, and recommended mitigations.

**Vulnerability Type:** {paper.vulnerability_analysis.vuln_type}
{f"**CWE ID:** {paper.vulnerability_analysis.cwe_id}" if paper.vulnerability_analysis.cwe_id else ""}
{f"**CVSS Score:** {paper.vulnerability_analysis.cvss_score}" if paper.vulnerability_analysis.cvss_score else ""}

---

## 2. Challenge Context

{paper.challenge_context}

---

## 3. Vulnerability Analysis

### 3.1 Affected Component

{paper.vulnerability_analysis.affected_component}

### 3.2 Root Cause

{paper.vulnerability_analysis.root_cause}

### 3.3 Technical Details

{paper.vulnerability_analysis.technical_details}

### 3.4 Exploitation Technique

{paper.vulnerability_analysis.exploitation_technique}

### 3.5 Impact Assessment

{paper.vulnerability_analysis.impact}

---

## 4. Methodology

{paper.methodology}

---

## 5. Proof of Concept

{paper.proof_of_concept}

"""
        if paper.code_samples:
            md += "### Code Samples\n\n"
            for name, code in paper.code_samples.items():
                lang = self._detect_language(name)
                md += f"#### {name}\n\n```{lang}\n{code}\n```\n\n"

        md += f"""---

## 6. Lessons Learned

"""
        for i, lesson in enumerate(paper.lessons_learned, 1):
            md += f"{i}. {lesson}\n"

        md += f"""
---

## 7. Recommendations

### For Developers

"""
        for rec in paper.recommendations:
            md += f"- {rec}\n"

        md += f"""
### Mitigation Strategy

{paper.vulnerability_analysis.mitigation}

---

## 8. Conclusion

{paper.conclusion}

---

## 9. References

"""
        for i, ref in enumerate(paper.references, 1):
            md += f"{i}. {ref}\n"

        if paper.vulnerability_analysis.references:
            md += "\n### Additional Resources\n\n"
            for ref in paper.vulnerability_analysis.references:
                md += f"- {ref}\n"

        if paper.appendix:
            md += """
---

## 10. Appendix

"""
            for title, content in paper.appendix.items():
                md += f"### {title}\n\n{content}\n\n"

        md += """
---

*This white paper was generated for educational purposes as part of CTF competition analysis.*
*Tinfoil Hats Team - FH Campus Wien*
"""
        return md

    def generate_latex(self, paper: WhitePaperContent) -> str:
        """Generate LaTeX white paper for professional formatting"""
        latex = r"""\documentclass[11pt,a4paper]{article}
\usepackage[utf8]{inputenc}
\usepackage{graphicx}
\usepackage{hyperref}
\usepackage{listings}
\usepackage{xcolor}
\usepackage{geometry}
\geometry{margin=1in}

\definecolor{codebg}{rgb}{0.95,0.95,0.95}
\lstset{
    backgroundcolor=\color{codebg},
    basicstyle=\ttfamily\small,
    breaklines=true,
    frame=single
}

\title{""" + paper.title + r"""}
\author{""" + r" \and ".join(paper.authors) + r"""}
\date{""" + datetime.now().strftime('%B %d, %Y') + r"""}

\begin{document}

\maketitle

\begin{abstract}
""" + paper.abstract + r"""
\end{abstract}

\tableofcontents
\newpage

\section{Introduction}

This white paper documents the analysis and exploitation of a security vulnerability discovered during a Capture The Flag (CTF) competition.

\textbf{Vulnerability Type:} """ + paper.vulnerability_analysis.vuln_type + r"""

"""
        if paper.vulnerability_analysis.cwe_id:
            latex += r"\textbf{CWE ID:} " + paper.vulnerability_analysis.cwe_id + r"\n\n"

        latex += r"""
\section{Challenge Context}

""" + paper.challenge_context + r"""

\section{Vulnerability Analysis}

\subsection{Root Cause}
""" + paper.vulnerability_analysis.root_cause + r"""

\subsection{Technical Details}
""" + paper.vulnerability_analysis.technical_details + r"""

\subsection{Exploitation Technique}
""" + paper.vulnerability_analysis.exploitation_technique + r"""

\section{Methodology}
""" + paper.methodology + r"""

\section{Proof of Concept}
""" + paper.proof_of_concept + r"""

"""
        if paper.code_samples:
            for name, code in paper.code_samples.items():
                latex += r"\subsection{" + name + r"}" + "\n"
                latex += r"\begin{lstlisting}" + "\n"
                latex += code + "\n"
                latex += r"\end{lstlisting}" + "\n\n"

        latex += r"""
\section{Lessons Learned}

\begin{enumerate}
"""
        for lesson in paper.lessons_learned:
            latex += r"\item " + lesson + "\n"

        latex += r"""
\end{enumerate}

\section{Recommendations}

\begin{itemize}
"""
        for rec in paper.recommendations:
            latex += r"\item " + rec + "\n"

        latex += r"""
\end{itemize}

\section{Conclusion}

""" + paper.conclusion + r"""

\section{References}

\begin{enumerate}
"""
        for ref in paper.references:
            latex += r"\item " + ref + "\n"

        latex += r"""
\end{enumerate}

\end{document}
"""
        return latex

    async def ai_enhance_analysis(self, vuln_type: str, context: str) -> Dict[str, str]:
        """Use AI to generate detailed vulnerability analysis"""
        if not self.ai:
            return {}

        vuln_info = VULNERABILITY_TYPES.get(vuln_type, {})

        prompt = f"""As a security researcher, provide a detailed technical analysis for a white paper about:

Vulnerability Type: {vuln_info.get('name', vuln_type)}
CWE: {vuln_info.get('cwe', 'N/A')}

Challenge Context:
{context}

Please provide:
1. Detailed root cause analysis (technical explanation of why this vulnerability exists)
2. Step-by-step exploitation technique
3. Impact assessment (confidentiality, integrity, availability)
4. Mitigation recommendations (code-level and architectural)
5. Related references (OWASP, CWE, academic papers)

Format as structured sections suitable for a white paper."""

        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                progress.add_task("Generating AI analysis...", total=None)
                response = await self.ai.query(prompt)

            if response.success:
                return {"ai_analysis": response.content}
        except Exception as e:
            console.print(f"[yellow]AI enhancement unavailable: {e}[/yellow]")

        return {}

    def save_whitepaper(self, paper: WhitePaperContent, formats: List[str] = None) -> Dict[str, Path]:
        """Save white paper in specified formats"""
        formats = formats or ["markdown", "latex"]
        saved = {}

        safe_title = "".join(c if c.isalnum() or c in "-_" else "_" for c in paper.title.lower())
        timestamp = datetime.now().strftime("%Y%m%d")

        if "markdown" in formats:
            md_path = self.output_dir / f"{safe_title}_{timestamp}.md"
            md_path.write_text(self.generate_markdown(paper))
            saved["markdown"] = md_path

        if "latex" in formats:
            tex_path = self.output_dir / f"{safe_title}_{timestamp}.tex"
            tex_path.write_text(self.generate_latex(paper))
            saved["latex"] = tex_path

        if "json" in formats:
            json_path = self.output_dir / f"{safe_title}_{timestamp}.json"
            json_path.write_text(json.dumps({
                "title": paper.title,
                "subtitle": paper.subtitle,
                "authors": paper.authors,
                "abstract": paper.abstract,
                "vulnerability_type": paper.vulnerability_analysis.vuln_type,
                "cwe_id": paper.vulnerability_analysis.cwe_id,
                "timestamp": datetime.now().isoformat(),
            }, indent=2))
            saved["json"] = json_path

        return saved

    def _detect_language(self, filename: str) -> str:
        """Detect programming language from filename"""
        ext_map = {
            ".py": "python", ".js": "javascript", ".c": "c",
            ".cpp": "cpp", ".sh": "bash", ".rb": "ruby",
            ".go": "go", ".rs": "rust", ".php": "php",
        }
        for ext, lang in ext_map.items():
            if filename.endswith(ext):
                return lang
        return "text"


def interactive_whitepaper():
    """Interactive white paper creation"""
    console.print(Panel.fit(
        "[bold cyan]CTF White Paper Generator[/bold cyan]\n"
        "Create detailed technical analysis documents",
        title="White Paper Generator"
    ))

    generator = WhitePaperGenerator()

    # Basic info
    title = Prompt.ask("White Paper Title")
    subtitle = Prompt.ask("Subtitle", default="Technical Analysis of a CTF Challenge")
    authors_input = Prompt.ask("Authors (comma-separated)", default="Tinfoil Hats Team")
    authors = [a.strip() for a in authors_input.split(",")]

    # Vulnerability type
    console.print("\n[bold]Vulnerability Types:[/bold]")
    for i, (key, info) in enumerate(VULNERABILITY_TYPES.items(), 1):
        console.print(f"  [{i}] {info['name']} ({info['cwe']})")

    vuln_choice = Prompt.ask("Select vulnerability type", default="1")
    try:
        vuln_key = list(VULNERABILITY_TYPES.keys())[int(vuln_choice) - 1]
        vuln_info = VULNERABILITY_TYPES[vuln_key]
    except (ValueError, IndexError):
        vuln_key = "custom"
        vuln_info = {"name": "Custom", "cwe": None}

    # Challenge context
    console.print("\n[dim]Enter challenge context (end with empty line):[/dim]")
    context_lines = []
    while True:
        line = input()
        if not line:
            break
        context_lines.append(line)
    challenge_context = "\n".join(context_lines)

    # Abstract
    console.print("\n[dim]Enter abstract (end with empty line):[/dim]")
    abstract_lines = []
    while True:
        line = input()
        if not line:
            break
        abstract_lines.append(line)
    abstract = "\n".join(abstract_lines)

    # Technical details
    console.print("\n[bold]Vulnerability Analysis[/bold]")
    root_cause = Prompt.ask("Root cause")
    technical_details = Prompt.ask("Technical details")
    exploitation = Prompt.ask("Exploitation technique")
    impact = Prompt.ask("Impact assessment")
    mitigation = Prompt.ask("Mitigation recommendations")

    vuln_analysis = VulnerabilityAnalysis(
        vuln_type=vuln_info["name"],
        cwe_id=vuln_info.get("cwe"),
        root_cause=root_cause,
        technical_details=technical_details,
        exploitation_technique=exploitation,
        impact=impact,
        mitigation=mitigation,
    )

    # Methodology
    methodology = Prompt.ask("\nMethodology used")

    # Proof of concept
    poc = Prompt.ask("Proof of concept description")

    # Code samples
    code_samples = {}
    if Confirm.ask("\nAdd code samples?", default=False):
        while True:
            filename = Prompt.ask("Filename (e.g., exploit.py)", default="")
            if not filename:
                break
            console.print("[dim]Enter code (end with 'END'):[/dim]")
            code_lines = []
            while True:
                line = input()
                if line == "END":
                    break
                code_lines.append(line)
            code_samples[filename] = "\n".join(code_lines)

    # Lessons learned
    console.print("\n[bold]Lessons Learned[/bold]")
    lessons = []
    while True:
        lesson = Prompt.ask(f"Lesson {len(lessons) + 1}", default="")
        if not lesson:
            break
        lessons.append(lesson)

    # Recommendations
    console.print("\n[bold]Recommendations[/bold]")
    recommendations = []
    while True:
        rec = Prompt.ask(f"Recommendation {len(recommendations) + 1}", default="")
        if not rec:
            break
        recommendations.append(rec)

    # Conclusion
    conclusion = Prompt.ask("\nConclusion")

    # References
    console.print("\n[bold]References[/bold]")
    references = []
    while True:
        ref = Prompt.ask(f"Reference {len(references) + 1}", default="")
        if not ref:
            break
        references.append(ref)

    # Create white paper
    paper = WhitePaperContent(
        title=title,
        subtitle=subtitle,
        authors=authors,
        abstract=abstract,
        challenge_context=challenge_context,
        vulnerability_analysis=vuln_analysis,
        methodology=methodology,
        proof_of_concept=poc,
        code_samples=code_samples,
        lessons_learned=lessons,
        recommendations=recommendations,
        conclusion=conclusion,
        references=references,
    )

    # Save
    saved = generator.save_whitepaper(paper)

    console.print("\n[bold green]White paper saved:[/bold green]")
    for fmt, path in saved.items():
        console.print(f"  {fmt}: {path}")


@click.group()
def cli():
    """CTF White Paper Generator"""
    pass


@cli.command()
def create():
    """Create a new white paper interactively"""
    interactive_whitepaper()


@cli.command()
def list_vulns():
    """List supported vulnerability types"""
    console.print("\n[bold]Supported Vulnerability Types:[/bold]\n")
    for key, info in VULNERABILITY_TYPES.items():
        console.print(f"  [cyan]{key}[/cyan]")
        console.print(f"    Name: {info['name']}")
        console.print(f"    CWE:  {info['cwe']}")
        console.print(f"    {info['description']}\n")


@cli.command()
def template():
    """Show white paper template structure"""
    template = """
White Paper Structure:

1. Title Page
   - Title, Authors, Date, Classification

2. Abstract
   - Brief summary of findings

3. Introduction
   - Vulnerability type, CWE, CVSS

4. Challenge Context
   - CTF details, challenge description

5. Vulnerability Analysis
   - Affected component
   - Root cause analysis
   - Technical details
   - Exploitation technique
   - Impact assessment

6. Methodology
   - Tools and techniques used

7. Proof of Concept
   - Step-by-step exploitation
   - Code samples

8. Lessons Learned
   - Key takeaways

9. Recommendations
   - Developer guidance
   - Mitigation strategies

10. Conclusion
    - Summary and final thoughts

11. References
    - Academic papers, CVEs, documentation

12. Appendix
    - Additional code, data, diagrams
"""
    console.print(Panel(template, title="White Paper Template", border_style="cyan"))


if __name__ == "__main__":
    cli()
