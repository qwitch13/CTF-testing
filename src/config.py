"""
CTF Helper Configuration
Handles API keys, settings, and environment configuration.
"""

import os
from pathlib import Path
from typing import Optional, Dict, Any
from dataclasses import dataclass, field
from dotenv import load_dotenv
import yaml

# Load environment variables
load_dotenv()


@dataclass
class AIConfig:
    """AI Provider Configuration"""
    claude_api_key: Optional[str] = None
    openai_api_key: Optional[str] = None
    gemini_api_key: Optional[str] = None
    perplexity_api_key: Optional[str] = None
    use_local_model: bool = True
    local_model_name: str = "llama"  # For Tahoe/MLX models

    # Model preferences
    preferred_provider: str = "claude"
    fallback_providers: list = field(default_factory=lambda: ["openai", "gemini", "local"])


@dataclass
class CrawlerConfig:
    """Web Crawler Configuration"""
    max_depth: int = 3
    max_pages: int = 100
    timeout: int = 30
    user_agent: str = "CTF-Helper/1.0 (Educational Security Tool)"
    respect_robots: bool = False  # CTF challenges often hide things in robots.txt
    follow_redirects: bool = True
    verify_ssl: bool = False  # Many CTF sites have self-signed certs


@dataclass
class LogConfig:
    """Logging Configuration"""
    log_dir: Path = field(default_factory=lambda: Path("logs"))
    log_level: str = "INFO"
    log_to_file: bool = True
    log_to_console: bool = True
    max_log_size: int = 10 * 1024 * 1024  # 10MB
    backup_count: int = 5


@dataclass
class CTFConfig:
    """Main CTF Helper Configuration"""
    ai: AIConfig = field(default_factory=AIConfig)
    crawler: CrawlerConfig = field(default_factory=CrawlerConfig)
    logging: LogConfig = field(default_factory=LogConfig)

    # Session settings
    session_dir: Path = field(default_factory=lambda: Path("sessions"))
    results_dir: Path = field(default_factory=lambda: Path("results"))

    # Challenge categories to test
    enabled_analyzers: list = field(default_factory=lambda: [
        "web", "crypto", "forensics", "steganography",
        "reverse", "pwn", "misc", "osint"
    ])

    @classmethod
    def load_from_env(cls) -> "CTFConfig":
        """Load configuration from environment variables"""
        ai_config = AIConfig(
            claude_api_key=os.getenv("ANTHROPIC_API_KEY") or os.getenv("CLAUDE_API_KEY"),
            openai_api_key=os.getenv("OPENAI_API_KEY"),
            gemini_api_key=os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY"),
            perplexity_api_key=os.getenv("PERPLEXITY_API_KEY"),
            use_local_model=os.getenv("USE_LOCAL_MODEL", "true").lower() == "true",
            preferred_provider=os.getenv("PREFERRED_AI_PROVIDER", "claude"),
        )

        crawler_config = CrawlerConfig(
            max_depth=int(os.getenv("CRAWLER_MAX_DEPTH", "3")),
            max_pages=int(os.getenv("CRAWLER_MAX_PAGES", "100")),
            timeout=int(os.getenv("CRAWLER_TIMEOUT", "30")),
        )

        log_config = LogConfig(
            log_dir=Path(os.getenv("LOG_DIR", "logs")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
        )

        return cls(
            ai=ai_config,
            crawler=crawler_config,
            logging=log_config,
        )

    @classmethod
    def load_from_yaml(cls, path: Path) -> "CTFConfig":
        """Load configuration from YAML file"""
        if not path.exists():
            return cls.load_from_env()

        with open(path, "r") as f:
            data = yaml.safe_load(f)

        # Merge with env config (env takes precedence for API keys)
        config = cls.load_from_env()

        if "crawler" in data:
            for key, value in data["crawler"].items():
                if hasattr(config.crawler, key):
                    setattr(config.crawler, key, value)

        if "logging" in data:
            for key, value in data["logging"].items():
                if hasattr(config.logging, key):
                    setattr(config.logging, key, value)

        if "analyzers" in data:
            config.enabled_analyzers = data["analyzers"]

        return config

    def save_to_yaml(self, path: Path):
        """Save configuration to YAML file"""
        data = {
            "crawler": {
                "max_depth": self.crawler.max_depth,
                "max_pages": self.crawler.max_pages,
                "timeout": self.crawler.timeout,
                "respect_robots": self.crawler.respect_robots,
            },
            "logging": {
                "log_level": self.logging.log_level,
                "log_to_file": self.logging.log_to_file,
            },
            "analyzers": self.enabled_analyzers,
            "ai": {
                "preferred_provider": self.ai.preferred_provider,
                "use_local_model": self.ai.use_local_model,
            }
        }

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False)


# Global config instance
_config: Optional[CTFConfig] = None


def get_config() -> CTFConfig:
    """Get the global configuration instance"""
    global _config
    if _config is None:
        config_path = Path("ctf_config.yaml")
        _config = CTFConfig.load_from_yaml(config_path) if config_path.exists() else CTFConfig.load_from_env()
    return _config


def set_config(config: CTFConfig):
    """Set the global configuration instance"""
    global _config
    _config = config
