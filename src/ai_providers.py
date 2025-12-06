"""
AI Provider Integration Layer
Supports Claude, OpenAI/ChatGPT, Gemini, Perplexity, and local models (Tahoe/MLX).
"""

import asyncio
import subprocess
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, List, Dict, Any, AsyncIterator
from enum import Enum

from config import get_config, AIConfig
from logger import get_logger, LogCategory


class AIProvider(Enum):
    CLAUDE = "claude"
    OPENAI = "openai"
    GEMINI = "gemini"
    PERPLEXITY = "perplexity"
    LOCAL = "local"


@dataclass
class AIResponse:
    """Standardized AI response"""
    provider: AIProvider
    content: str
    model: str
    tokens_used: Optional[int] = None
    raw_response: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    success: bool = True


class BaseAIProvider(ABC):
    """Base class for AI providers"""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.logger = get_logger()

    @abstractmethod
    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        """Send a query to the AI provider"""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if the provider is available"""
        pass

    def _create_ctf_system_prompt(self, context: Dict[str, Any] = None) -> str:
        """Create a CTF-focused system prompt"""
        base_prompt = """You are an expert CTF (Capture The Flag) security challenge solver.
You have deep knowledge of:
- Web security (XSS, SQLi, CSRF, SSRF, command injection, path traversal, etc.)
- Cryptography (classic ciphers, modern crypto, hash cracking, etc.)
- Forensics (file analysis, memory forensics, network forensics)
- Steganography (image, audio, text hiding techniques)
- Reverse engineering (binary analysis, decompilation)
- Binary exploitation (buffer overflows, format strings, ROP)
- OSINT (open source intelligence gathering)

When analyzing CTF challenges:
1. First identify the challenge category and type
2. Look for common CTF patterns and hints
3. Suggest specific tools and techniques
4. Provide step-by-step solution approaches
5. If you identify a flag pattern, highlight it clearly

Be concise but thorough. Focus on actionable insights."""

        if context:
            base_prompt += f"\n\nContext about the current challenge:\n"
            if context.get("url"):
                base_prompt += f"- Target URL: {context['url']}\n"
            if context.get("category"):
                base_prompt += f"- Challenge category: {context['category']}\n"
            if context.get("findings"):
                base_prompt += f"- Current findings: {context['findings']}\n"

        return base_prompt


class ClaudeProvider(BaseAIProvider):
    """Anthropic Claude API provider"""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key or get_config().ai.claude_api_key)
        self.client = None
        if self.api_key:
            try:
                import anthropic
                self.client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                self.logger.warning("anthropic package not installed", category=LogCategory.AI)

    def is_available(self) -> bool:
        return self.client is not None and self.api_key is not None

    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        if not self.is_available():
            return AIResponse(
                provider=AIProvider.CLAUDE,
                content="",
                model="",
                error="Claude API not available",
                success=False
            )

        self.logger.ai_request("Claude", prompt[:100])

        try:
            system = system_prompt or self._create_ctf_system_prompt(context)

            # Run in executor since anthropic is synchronous
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.client.messages.create(
                    model="claude-sonnet-4-20250514",
                    max_tokens=4096,
                    system=system,
                    messages=[{"role": "user", "content": prompt}]
                )
            )

            content = response.content[0].text
            self.logger.ai_response("Claude", content[:100])

            return AIResponse(
                provider=AIProvider.CLAUDE,
                content=content,
                model=response.model,
                tokens_used=response.usage.input_tokens + response.usage.output_tokens,
                raw_response={"id": response.id}
            )

        except Exception as e:
            self.logger.error(f"Claude API error: {e}", category=LogCategory.AI)
            return AIResponse(
                provider=AIProvider.CLAUDE,
                content="",
                model="",
                error=str(e),
                success=False
            )


class OpenAIProvider(BaseAIProvider):
    """OpenAI/ChatGPT API provider"""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key or get_config().ai.openai_api_key)
        self.client = None
        if self.api_key:
            try:
                from openai import OpenAI
                self.client = OpenAI(api_key=self.api_key)
            except ImportError:
                self.logger.warning("openai package not installed", category=LogCategory.AI)

    def is_available(self) -> bool:
        return self.client is not None and self.api_key is not None

    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        if not self.is_available():
            return AIResponse(
                provider=AIProvider.OPENAI,
                content="",
                model="",
                error="OpenAI API not available",
                success=False
            )

        self.logger.ai_request("OpenAI", prompt[:100])

        try:
            system = system_prompt or self._create_ctf_system_prompt(context)

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.client.chat.completions.create(
                    model="gpt-4-turbo-preview",
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt}
                    ],
                    max_tokens=4096
                )
            )

            content = response.choices[0].message.content
            self.logger.ai_response("OpenAI", content[:100])

            return AIResponse(
                provider=AIProvider.OPENAI,
                content=content,
                model=response.model,
                tokens_used=response.usage.total_tokens if response.usage else None,
                raw_response={"id": response.id}
            )

        except Exception as e:
            self.logger.error(f"OpenAI API error: {e}", category=LogCategory.AI)
            return AIResponse(
                provider=AIProvider.OPENAI,
                content="",
                model="",
                error=str(e),
                success=False
            )


class GeminiProvider(BaseAIProvider):
    """Google Gemini API provider"""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key or get_config().ai.gemini_api_key)
        self.model = None
        if self.api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self.model = genai.GenerativeModel("gemini-pro")
            except ImportError:
                self.logger.warning("google-generativeai package not installed", category=LogCategory.AI)

    def is_available(self) -> bool:
        return self.model is not None and self.api_key is not None

    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        if not self.is_available():
            return AIResponse(
                provider=AIProvider.GEMINI,
                content="",
                model="",
                error="Gemini API not available",
                success=False
            )

        self.logger.ai_request("Gemini", prompt[:100])

        try:
            system = system_prompt or self._create_ctf_system_prompt(context)
            full_prompt = f"{system}\n\nUser Query:\n{prompt}"

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.model.generate_content(full_prompt)
            )

            content = response.text
            self.logger.ai_response("Gemini", content[:100])

            return AIResponse(
                provider=AIProvider.GEMINI,
                content=content,
                model="gemini-pro",
            )

        except Exception as e:
            self.logger.error(f"Gemini API error: {e}", category=LogCategory.AI)
            return AIResponse(
                provider=AIProvider.GEMINI,
                content="",
                model="",
                error=str(e),
                success=False
            )


class PerplexityProvider(BaseAIProvider):
    """Perplexity API provider (uses OpenAI-compatible API)"""

    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key or get_config().ai.perplexity_api_key)
        self.client = None
        if self.api_key:
            try:
                from openai import OpenAI
                self.client = OpenAI(
                    api_key=self.api_key,
                    base_url="https://api.perplexity.ai"
                )
            except ImportError:
                self.logger.warning("openai package not installed (needed for Perplexity)", category=LogCategory.AI)

    def is_available(self) -> bool:
        return self.client is not None and self.api_key is not None

    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        if not self.is_available():
            return AIResponse(
                provider=AIProvider.PERPLEXITY,
                content="",
                model="",
                error="Perplexity API not available",
                success=False
            )

        self.logger.ai_request("Perplexity", prompt[:100])

        try:
            system = system_prompt or self._create_ctf_system_prompt(context)

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.client.chat.completions.create(
                    model="llama-3.1-sonar-large-128k-online",
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt}
                    ],
                    max_tokens=4096
                )
            )

            content = response.choices[0].message.content
            self.logger.ai_response("Perplexity", content[:100])

            return AIResponse(
                provider=AIProvider.PERPLEXITY,
                content=content,
                model="llama-3.1-sonar-large-128k-online",
                tokens_used=response.usage.total_tokens if response.usage else None,
            )

        except Exception as e:
            self.logger.error(f"Perplexity API error: {e}", category=LogCategory.AI)
            return AIResponse(
                provider=AIProvider.PERPLEXITY,
                content="",
                model="",
                error=str(e),
                success=False
            )


class LocalModelProvider(BaseAIProvider):
    """
    Local model provider for macOS using MLX/Tahoe or ollama.
    Supports models running locally on Apple Silicon.
    """

    def __init__(self):
        super().__init__()
        self.config = get_config().ai
        self._available = None

    def is_available(self) -> bool:
        if self._available is not None:
            return self._available

        # Check for ollama
        try:
            result = subprocess.run(
                ["ollama", "list"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                self._available = True
                return True
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # Check for mlx_lm (Apple MLX)
        try:
            result = subprocess.run(
                ["python3", "-c", "import mlx_lm; print('ok')"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0 and "ok" in result.stdout:
                self._available = True
                return True
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        self._available = False
        return False

    async def query(self, prompt: str, system_prompt: str = None, context: Dict[str, Any] = None) -> AIResponse:
        if not self.is_available():
            return AIResponse(
                provider=AIProvider.LOCAL,
                content="",
                model="",
                error="No local model available (install ollama or mlx_lm)",
                success=False
            )

        self.logger.ai_request("Local", prompt[:100])

        # Try ollama first
        try:
            system = system_prompt or self._create_ctf_system_prompt(context)
            full_prompt = f"System: {system}\n\nUser: {prompt}\n\nAssistant:"

            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    ["ollama", "run", "llama3.2", full_prompt],
                    capture_output=True,
                    text=True,
                    timeout=120
                )
            )

            if result.returncode == 0:
                content = result.stdout.strip()
                self.logger.ai_response("Local (ollama)", content[:100])
                return AIResponse(
                    provider=AIProvider.LOCAL,
                    content=content,
                    model="llama3.2 (ollama)",
                )
        except Exception as e:
            self.logger.debug(f"Ollama failed: {e}", category=LogCategory.AI)

        return AIResponse(
            provider=AIProvider.LOCAL,
            content="",
            model="",
            error="Local model query failed",
            success=False
        )


class AIOrchestrator:
    """
    Orchestrates multiple AI providers with fallback support.
    Can query multiple providers and combine results.
    """

    def __init__(self):
        self.config = get_config().ai
        self.logger = get_logger()

        # Initialize all providers
        self.providers: Dict[AIProvider, BaseAIProvider] = {
            AIProvider.CLAUDE: ClaudeProvider(),
            AIProvider.OPENAI: OpenAIProvider(),
            AIProvider.GEMINI: GeminiProvider(),
            AIProvider.PERPLEXITY: PerplexityProvider(),
            AIProvider.LOCAL: LocalModelProvider(),
        }

    def get_available_providers(self) -> List[AIProvider]:
        """Get list of available providers"""
        return [p for p, provider in self.providers.items() if provider.is_available()]

    async def query(
        self,
        prompt: str,
        provider: AIProvider = None,
        system_prompt: str = None,
        context: Dict[str, Any] = None,
        fallback: bool = True
    ) -> AIResponse:
        """
        Query an AI provider with optional fallback.
        """
        # Determine provider order
        if provider:
            providers_to_try = [provider]
            if fallback:
                providers_to_try.extend([
                    p for p in self._get_fallback_order()
                    if p != provider
                ])
        else:
            providers_to_try = self._get_fallback_order()

        # Try each provider
        for p in providers_to_try:
            if not self.providers[p].is_available():
                continue

            response = await self.providers[p].query(prompt, system_prompt, context)
            if response.success:
                return response

            self.logger.warning(
                f"Provider {p.value} failed: {response.error}",
                category=LogCategory.AI
            )

        return AIResponse(
            provider=AIProvider.LOCAL,
            content="",
            model="",
            error="All AI providers failed",
            success=False
        )

    async def query_multiple(
        self,
        prompt: str,
        providers: List[AIProvider] = None,
        system_prompt: str = None,
        context: Dict[str, Any] = None
    ) -> Dict[AIProvider, AIResponse]:
        """
        Query multiple providers in parallel for comparison.
        Useful for getting diverse perspectives on a challenge.
        """
        if providers is None:
            providers = self.get_available_providers()

        tasks = []
        for p in providers:
            if self.providers[p].is_available():
                tasks.append(
                    (p, self.providers[p].query(prompt, system_prompt, context))
                )

        results = {}
        for provider, task in tasks:
            results[provider] = await task

        return results

    async def analyze_ctf_challenge(
        self,
        challenge_data: Dict[str, Any],
        specific_question: str = None
    ) -> AIResponse:
        """
        Analyze a CTF challenge using the best available AI.
        """
        prompt = self._build_challenge_prompt(challenge_data, specific_question)
        context = {
            "url": challenge_data.get("url"),
            "category": challenge_data.get("category"),
            "findings": challenge_data.get("findings", [])
        }

        return await self.query(prompt, context=context)

    def _build_challenge_prompt(self, data: Dict[str, Any], question: str = None) -> str:
        """Build a prompt for CTF challenge analysis"""
        prompt_parts = ["Analyze this CTF challenge:\n"]

        if data.get("url"):
            prompt_parts.append(f"Target: {data['url']}")

        if data.get("category"):
            prompt_parts.append(f"Category: {data['category']}")

        if data.get("description"):
            prompt_parts.append(f"Description: {data['description']}")

        if data.get("source_code"):
            prompt_parts.append(f"Source Code:\n```\n{data['source_code'][:2000]}\n```")

        if data.get("headers"):
            prompt_parts.append(f"HTTP Headers: {json.dumps(data['headers'], indent=2)}")

        if data.get("forms"):
            prompt_parts.append(f"Forms found: {json.dumps(data['forms'], indent=2)}")

        if data.get("findings"):
            prompt_parts.append(f"Current findings: {data['findings']}")

        if question:
            prompt_parts.append(f"\nSpecific question: {question}")
        else:
            prompt_parts.append("\nProvide:")
            prompt_parts.append("1. Challenge type identification")
            prompt_parts.append("2. Potential vulnerabilities")
            prompt_parts.append("3. Recommended tools and techniques")
            prompt_parts.append("4. Step-by-step solution approach")

        return "\n".join(prompt_parts)

    def _get_fallback_order(self) -> List[AIProvider]:
        """Get provider fallback order based on config"""
        preferred = AIProvider(self.config.preferred_provider)
        order = [preferred]

        for p_name in self.config.fallback_providers:
            try:
                p = AIProvider(p_name)
                if p not in order:
                    order.append(p)
            except ValueError:
                continue

        # Add any remaining providers
        for p in AIProvider:
            if p not in order:
                order.append(p)

        return order
