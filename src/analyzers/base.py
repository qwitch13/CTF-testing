"""
Base Analyzer Class
Foundation for all CTF challenge analyzers.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional
from enum import Enum
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logger import get_logger, LogCategory
from ai_providers import AIOrchestrator


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """A single finding from analysis"""
    title: str
    description: str
    severity: Severity
    category: str
    evidence: str = ""
    recommendation: str = ""
    tools: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


@dataclass
class AnalysisResult:
    """Result of an analyzer run"""
    analyzer_name: str
    target: str
    success: bool
    findings: List[Finding] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def has_critical_findings(self) -> bool:
        return any(f.severity == Severity.CRITICAL for f in self.findings)

    def has_high_findings(self) -> bool:
        return any(f.severity in [Severity.CRITICAL, Severity.HIGH] for f in self.findings)

    def get_flag_candidates(self) -> List[str]:
        """Extract potential flag values from findings"""
        import re
        candidates = []
        flag_patterns = [
            r"flag\{[^}]+\}",
            r"CTF\{[^}]+\}",
            r"[A-Z]+\{[^}]+\}",  # Generic flag format
        ]
        for finding in self.findings:
            text = f"{finding.title} {finding.description} {finding.evidence}"
            for pattern in flag_patterns:
                matches = re.findall(pattern, text, re.IGNORECASE)
                candidates.extend(matches)
        return list(set(candidates))


class BaseAnalyzer(ABC):
    """
    Base class for CTF challenge analyzers.
    All specific analyzers inherit from this.
    """

    name: str = "base"
    description: str = "Base analyzer"
    categories: List[str] = []

    def __init__(self):
        self.logger = get_logger()
        self.ai = AIOrchestrator()

    @abstractmethod
    async def analyze(self, target: str, data: Dict[str, Any] = None) -> AnalysisResult:
        """
        Perform analysis on the target.
        Must be implemented by subclasses.
        """
        pass

    @abstractmethod
    def get_tests(self) -> List[Dict[str, Any]]:
        """
        Return list of available tests for this analyzer.
        Each test should have: name, description, function
        """
        pass

    async def run_test(self, test_name: str, target: str, **kwargs) -> AnalysisResult:
        """Run a specific test by name"""
        tests = {t["name"]: t for t in self.get_tests()}
        if test_name not in tests:
            return AnalysisResult(
                analyzer_name=self.name,
                target=target,
                success=False,
                error=f"Unknown test: {test_name}"
            )

        test = tests[test_name]
        self.logger.test_start(test_name, target)

        try:
            result = await test["function"](target, **kwargs)
            self.logger.test_result(
                test_name,
                target,
                success=len(result.findings) > 0,
                findings=[f.title for f in result.findings]
            )
            return result
        except Exception as e:
            self.logger.error(f"Test {test_name} failed: {e}", category=LogCategory.TEST)
            return AnalysisResult(
                analyzer_name=self.name,
                target=target,
                success=False,
                error=str(e)
            )

    async def get_ai_analysis(self, data: Dict[str, Any], question: str = None) -> str:
        """Get AI analysis of the findings"""
        response = await self.ai.analyze_ctf_challenge(data, question)
        if response.success:
            return response.content
        return f"AI analysis failed: {response.error}"

    def _create_finding(
        self,
        title: str,
        description: str,
        severity: Severity,
        evidence: str = "",
        recommendation: str = "",
        tools: List[str] = None
    ) -> Finding:
        """Helper to create findings"""
        return Finding(
            title=title,
            description=description,
            severity=severity,
            category=self.name,
            evidence=evidence,
            recommendation=recommendation,
            tools=tools or []
        )
