"""
CTF Web Crawler
Crawls websites looking for CTF-relevant content, hidden files, and attack surfaces.
"""

import asyncio
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any
from urllib.parse import urljoin, urlparse, parse_qs
from pathlib import Path
import aiohttp
from bs4 import BeautifulSoup
import validators

from config import get_config, CrawlerConfig
from logger import get_logger, LogCategory


@dataclass
class CrawledPage:
    """Represents a crawled page with all extracted data"""
    url: str
    status_code: int
    content_type: str
    content: str
    headers: Dict[str, str]
    links: List[str] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    comments: List[str] = field(default_factory=list)
    inputs: List[Dict[str, str]] = field(default_factory=list)
    cookies: Dict[str, str] = field(default_factory=dict)
    interesting_findings: List[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    """Result of a complete crawl session"""
    target: str
    pages: Dict[str, CrawledPage] = field(default_factory=dict)
    discovered_paths: Set[str] = field(default_factory=set)
    discovered_params: Dict[str, Set[str]] = field(default_factory=dict)
    technologies: Set[str] = field(default_factory=set)
    potential_vulns: List[Dict[str, Any]] = field(default_factory=list)
    interesting_files: List[str] = field(default_factory=list)
    api_endpoints: List[str] = field(default_factory=list)


class CTFCrawler:
    """
    Web crawler optimized for CTF challenges.
    Looks for hidden files, comments, exposed endpoints, and more.
    """

    # Common CTF-relevant paths to check
    COMMON_CTF_PATHS = [
        "/robots.txt", "/.git/HEAD", "/.git/config", "/.svn/entries",
        "/.htaccess", "/.htpasswd", "/.env", "/config.php", "/config.php.bak",
        "/backup.zip", "/backup.tar.gz", "/db.sql", "/database.sql",
        "/flag.txt", "/flag", "/flag.php", "/secret.txt", "/admin",
        "/admin.php", "/login", "/login.php", "/api", "/api/v1",
        "/.well-known/security.txt", "/sitemap.xml", "/crossdomain.xml",
        "/phpinfo.php", "/info.php", "/test.php", "/debug", "/console",
        "/swagger.json", "/api-docs", "/graphql", "/graphiql",
        "/.DS_Store", "/web.config", "/server-status", "/server-info",
        "/wp-config.php.bak", "/id_rsa", "/.ssh/id_rsa", "/private.key",
        "/debug.log", "/error.log", "/access.log", "/.bash_history",
        "/composer.json", "/package.json", "/Gemfile", "/requirements.txt",
    ]

    # Patterns that might indicate interesting content
    INTERESTING_PATTERNS = [
        (r"flag\{[^}]+\}", "Potential flag found"),
        (r"CTF\{[^}]+\}", "Potential CTF flag found"),
        (r"[A-Za-z0-9+/]{40,}={0,2}", "Potential Base64 encoded data"),
        (r"password\s*[=:]\s*['\"]?[\w]+", "Potential hardcoded password"),
        (r"api[_-]?key\s*[=:]\s*['\"]?[\w]+", "Potential API key"),
        (r"secret\s*[=:]\s*['\"]?[\w]+", "Potential secret"),
        (r"<!--.*?-->", "HTML comment"),
        (r"/\*.*?\*/", "Code comment"),
        (r"(?:admin|root|administrator):\w+", "Potential credentials"),
        (r"(?:mysql|postgres|mongodb)://[^\s]+", "Database connection string"),
        (r"Bearer\s+[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+", "JWT Token"),
    ]

    def __init__(self, config: CrawlerConfig = None):
        self.config = config or get_config().crawler
        self.logger = get_logger()
        self.visited: Set[str] = set()
        self.to_visit: asyncio.Queue = asyncio.Queue()
        self.result: Optional[CrawlResult] = None

    async def crawl(self, target: str) -> CrawlResult:
        """
        Main crawl function. Crawls the target and returns results.
        """
        # Normalize target URL
        if not target.startswith(("http://", "https://")):
            target = f"http://{target}"

        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        self.result = CrawlResult(target=target)
        self.visited.clear()

        self.logger.info(f"Starting crawl of {target}", category=LogCategory.CRAWLER, target=target)

        # Create aiohttp session
        connector = aiohttp.TCPConnector(ssl=self.config.verify_ssl)
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"User-Agent": self.config.user_agent}
        ) as session:
            # First, check common CTF paths
            await self._check_common_paths(session, base_url)

            # Add initial URL to queue
            await self.to_visit.put((target, 0))

            # Crawl with workers
            workers = [asyncio.create_task(self._crawl_worker(session, base_url))
                      for _ in range(5)]

            # Wait for queue to be processed
            await self.to_visit.join()

            # Cancel workers
            for worker in workers:
                worker.cancel()

        self.logger.info(
            f"Crawl complete. Found {len(self.result.pages)} pages, "
            f"{len(self.result.interesting_files)} interesting files",
            category=LogCategory.CRAWLER,
            target=target
        )

        return self.result

    async def _crawl_worker(self, session: aiohttp.ClientSession, base_url: str):
        """Worker coroutine for crawling"""
        while True:
            try:
                url, depth = await self.to_visit.get()

                if url in self.visited or depth > self.config.max_depth:
                    self.to_visit.task_done()
                    continue

                if len(self.visited) >= self.config.max_pages:
                    self.to_visit.task_done()
                    continue

                self.visited.add(url)

                try:
                    page = await self._fetch_page(session, url)
                    if page:
                        self.result.pages[url] = page

                        # Check for interesting content
                        self._analyze_page(page)

                        # Queue new URLs
                        for link in page.links:
                            full_url = urljoin(url, link)
                            if self._should_crawl(full_url, base_url):
                                await self.to_visit.put((full_url, depth + 1))

                except Exception as e:
                    self.logger.debug(f"Error crawling {url}: {e}", category=LogCategory.CRAWLER)

                self.to_visit.task_done()

            except asyncio.CancelledError:
                break

    async def _fetch_page(self, session: aiohttp.ClientSession, url: str) -> Optional[CrawledPage]:
        """Fetch and parse a single page"""
        try:
            async with session.get(url, allow_redirects=self.config.follow_redirects) as response:
                content_type = response.headers.get("Content-Type", "")
                content = ""

                # Only parse text content
                if "text" in content_type or "json" in content_type or "xml" in content_type:
                    content = await response.text()

                page = CrawledPage(
                    url=url,
                    status_code=response.status,
                    content_type=content_type,
                    content=content,
                    headers=dict(response.headers),
                )

                # Extract cookies
                page.cookies = {c.key: c.value for c in session.cookie_jar}

                # Parse HTML content
                if "text/html" in content_type:
                    self._parse_html(page, content)

                interesting = len(page.interesting_findings) > 0 or len(page.comments) > 0
                self.logger.crawler_found(url, content_type, interesting)

                return page

        except Exception as e:
            self.logger.debug(f"Failed to fetch {url}: {e}", category=LogCategory.CRAWLER)
            return None

    def _parse_html(self, page: CrawledPage, content: str):
        """Parse HTML content and extract relevant data"""
        soup = BeautifulSoup(content, "lxml")

        # Extract links
        for a in soup.find_all("a", href=True):
            page.links.append(a["href"])

        # Extract forms
        for form in soup.find_all("form"):
            form_data = {
                "action": form.get("action", ""),
                "method": form.get("method", "GET").upper(),
                "inputs": []
            }
            for inp in form.find_all(["input", "textarea", "select"]):
                form_data["inputs"].append({
                    "name": inp.get("name", ""),
                    "type": inp.get("type", "text"),
                    "value": inp.get("value", "")
                })
            page.forms.append(form_data)

        # Extract scripts
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                page.scripts.append(src)
            elif script.string:
                page.scripts.append(f"inline:{script.string[:200]}...")

        # Extract HTML comments
        comments = soup.find_all(string=lambda text: isinstance(text, str) and text.strip().startswith("<!--"))
        import re
        for comment in re.findall(r"<!--(.*?)-->", content, re.DOTALL):
            comment_text = comment.strip()
            if comment_text and len(comment_text) > 2:
                page.comments.append(comment_text)

        # Extract all inputs
        for inp in soup.find_all(["input", "textarea"]):
            page.inputs.append({
                "name": inp.get("name", ""),
                "type": inp.get("type", "text"),
                "id": inp.get("id", ""),
                "value": inp.get("value", "")
            })

    def _analyze_page(self, page: CrawledPage):
        """Analyze page content for CTF-relevant information"""
        content = page.content

        # Check for interesting patterns
        for pattern, description in self.INTERESTING_PATTERNS:
            matches = re.findall(pattern, content, re.IGNORECASE | re.DOTALL)
            for match in matches[:5]:  # Limit matches
                finding = f"{description}: {match[:100]}"
                if finding not in page.interesting_findings:
                    page.interesting_findings.append(finding)
                    self.logger.finding("content", finding, "medium", page.url)

        # Check headers for interesting info
        interesting_headers = ["X-Powered-By", "Server", "X-Debug", "X-Flag", "X-Custom"]
        for header in interesting_headers:
            if header in page.headers:
                self.result.technologies.add(page.headers[header])
                if "debug" in header.lower() or "flag" in header.lower():
                    self.logger.finding("header", f"{header}: {page.headers[header]}", "high", page.url)

        # Check for comments with potentially useful info
        for comment in page.comments:
            if any(word in comment.lower() for word in ["password", "todo", "fixme", "secret", "key", "flag", "admin"]):
                self.logger.finding("comment", f"Interesting comment: {comment[:100]}", "medium", page.url)

        # Record discovered parameters
        parsed = urlparse(page.url)
        params = parse_qs(parsed.query)
        path = parsed.path
        self.result.discovered_paths.add(path)

        if path not in self.result.discovered_params:
            self.result.discovered_params[path] = set()
        for param in params.keys():
            self.result.discovered_params[path].add(param)

        # Identify API endpoints
        if "/api" in page.url or "json" in page.content_type:
            self.result.api_endpoints.append(page.url)

    async def _check_common_paths(self, session: aiohttp.ClientSession, base_url: str):
        """Check common CTF-relevant paths"""
        self.logger.info("Checking common CTF paths...", category=LogCategory.CRAWLER)

        tasks = []
        for path in self.COMMON_CTF_PATHS:
            url = urljoin(base_url, path)
            tasks.append(self._check_path(session, url, path))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, tuple) and result[0]:
                url, status, content_preview = result
                self.result.interesting_files.append(url)
                self.logger.finding(
                    "hidden_file",
                    f"Found {url} (status: {status})",
                    "high",
                    url
                )

    async def _check_path(self, session: aiohttp.ClientSession, url: str, path: str) -> Tuple[Optional[str], int, str]:
        """Check if a path exists and contains interesting content"""
        try:
            async with session.get(url, allow_redirects=False) as response:
                if response.status == 200:
                    content = await response.text()
                    # Verify it's not a generic 404 page
                    if not self._is_soft_404(content, path):
                        return (url, response.status, content[:200])
                return (None, response.status, "")
        except:
            return (None, 0, "")

    def _is_soft_404(self, content: str, path: str) -> bool:
        """Detect soft 404 pages"""
        soft_404_indicators = [
            "page not found", "404", "not found", "does not exist",
            "couldn't find", "no longer available"
        ]
        content_lower = content.lower()
        return any(indicator in content_lower for indicator in soft_404_indicators)

    def _should_crawl(self, url: str, base_url: str) -> bool:
        """Determine if a URL should be crawled"""
        if not validators.url(url):
            return False

        parsed = urlparse(url)
        base_parsed = urlparse(base_url)

        # Stay on same domain
        if parsed.netloc != base_parsed.netloc:
            return False

        # Skip certain extensions
        skip_extensions = [".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip", ".tar", ".gz"]
        if any(parsed.path.lower().endswith(ext) for ext in skip_extensions):
            return False

        return url not in self.visited

    def get_attack_surface(self) -> Dict[str, Any]:
        """Get a summary of the attack surface"""
        if not self.result:
            return {}

        forms_with_inputs = []
        for url, page in self.result.pages.items():
            for form in page.forms:
                forms_with_inputs.append({
                    "url": url,
                    "action": form["action"],
                    "method": form["method"],
                    "inputs": form["inputs"]
                })

        return {
            "target": self.result.target,
            "pages_crawled": len(self.result.pages),
            "unique_paths": list(self.result.discovered_paths),
            "parameters": {k: list(v) for k, v in self.result.discovered_params.items()},
            "forms": forms_with_inputs,
            "api_endpoints": self.result.api_endpoints,
            "interesting_files": self.result.interesting_files,
            "technologies": list(self.result.technologies),
            "potential_vulns": self.result.potential_vulns,
        }
