"""
Forensics Analyzer
Analyzes files and data for CTF forensics challenges.
"""

import os
import re
import struct
from pathlib import Path
from typing import Dict, List, Any, Optional
import asyncio

from .base import BaseAnalyzer, AnalysisResult, Finding, Severity


class ForensicsAnalyzer(BaseAnalyzer):
    """
    Analyzes files for forensics challenges.
    """

    name = "forensics"
    description = "File and data forensics analysis"
    categories = ["forensics", "files", "memory", "network"]

    # File signatures (magic bytes)
    FILE_SIGNATURES = {
        b'\x89PNG\r\n\x1a\n': 'PNG Image',
        b'\xff\xd8\xff': 'JPEG Image',
        b'GIF87a': 'GIF Image (87a)',
        b'GIF89a': 'GIF Image (89a)',
        b'PK\x03\x04': 'ZIP Archive',
        b'PK\x05\x06': 'ZIP Archive (empty)',
        b'Rar!\x1a\x07': 'RAR Archive',
        b'\x1f\x8b\x08': 'GZIP Archive',
        b'BZh': 'BZIP2 Archive',
        b'\x7fELF': 'ELF Executable',
        b'MZ': 'DOS/Windows Executable',
        b'%PDF': 'PDF Document',
        b'{\rtf': 'RTF Document',
        b'SQLite format 3': 'SQLite Database',
        b'\x00\x00\x00\x1cftyp': 'MP4 Video',
        b'\x00\x00\x00\x18ftyp': 'MP4 Video',
        b'RIFF': 'RIFF (WAV/AVI)',
        b'ID3': 'MP3 Audio (ID3)',
        b'\xff\xfb': 'MP3 Audio',
        b'OggS': 'OGG Audio',
        b'fLaC': 'FLAC Audio',
    }

    # Strings that indicate interesting content
    INTERESTING_STRINGS = [
        r'flag\{[^}]+\}',
        r'CTF\{[^}]+\}',
        r'password[=:\s]+\S+',
        r'secret[=:\s]+\S+',
        r'key[=:\s]+[A-Za-z0-9+/=]+',
        r'admin[=:\s]+\S+',
        r'token[=:\s]+\S+',
        r'https?://[^\s]+',
        r'[A-Za-z0-9+/]{40,}={0,2}',  # Base64
    ]

    def get_tests(self) -> List[Dict[str, Any]]:
        """Return available forensics tests"""
        return [
            {
                "name": "file_type",
                "description": "Identify file type from magic bytes",
                "function": self._identify_file_type,
            },
            {
                "name": "strings",
                "description": "Extract strings from binary",
                "function": self._extract_strings,
            },
            {
                "name": "metadata",
                "description": "Extract file metadata",
                "function": self._extract_metadata,
            },
            {
                "name": "hidden_data",
                "description": "Check for hidden/appended data",
                "function": self._check_hidden_data,
            },
            {
                "name": "hex_analysis",
                "description": "Hex dump and analysis",
                "function": self._hex_analysis,
            },
            {
                "name": "archive",
                "description": "Analyze archive contents",
                "function": self._analyze_archive,
            },
            {
                "name": "full",
                "description": "Run full forensics analysis",
                "function": self.analyze,
            },
        ]

    async def analyze(self, target: str, data: Dict[str, Any] = None) -> AnalysisResult:
        """
        Perform comprehensive forensics analysis on a file.
        Target is the file path.
        """
        result = AnalysisResult(
            analyzer_name=self.name,
            target=target,
            success=True
        )

        path = Path(target)
        if not path.exists():
            result.success = False
            result.error = f"File not found: {target}"
            return result

        # Run all analysis functions
        analysis_funcs = [
            self._identify_file_type,
            self._extract_strings,
            self._check_hidden_data,
            self._hex_analysis,
        ]

        for func in analysis_funcs:
            try:
                func_result = await func(target)
                result.findings.extend(func_result.findings)
                result.suggestions.extend(func_result.suggestions)
            except Exception as e:
                self.logger.warning(f"Forensics analysis {func.__name__} failed: {e}")

        # Get AI suggestions
        if result.findings:
            ai_suggestions = await self._get_ai_forensics_help(target, result.findings)
            result.suggestions.extend(ai_suggestions)

        return result

    async def _identify_file_type(self, target: str, **kwargs) -> AnalysisResult:
        """Identify file type from magic bytes"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            with open(target, 'rb') as f:
                header = f.read(32)

            identified = False
            for signature, file_type in self.FILE_SIGNATURES.items():
                if header.startswith(signature):
                    result.findings.append(self._create_finding(
                        title=f"File Type: {file_type}",
                        description=f"Identified via magic bytes",
                        severity=Severity.INFO,
                        evidence=f"Magic: {signature[:8].hex()}",
                        tools=["file", "hexdump", "binwalk"]
                    ))
                    identified = True
                    break

            if not identified:
                result.findings.append(self._create_finding(
                    title="Unknown File Type",
                    description="Magic bytes don't match known signatures",
                    severity=Severity.INFO,
                    evidence=f"Header: {header[:16].hex()}",
                ))
                result.suggestions.append("Check if file header is corrupted")
                result.suggestions.append("Try: file -k <filename> for multiple matches")

            # Check for mismatched extension
            extension = Path(target).suffix.lower()
            expected_extensions = {
                'PNG Image': ['.png'],
                'JPEG Image': ['.jpg', '.jpeg'],
                'ZIP Archive': ['.zip', '.docx', '.xlsx', '.jar', '.apk'],
                'PDF Document': ['.pdf'],
                'ELF Executable': ['', '.elf', '.so', '.o'],
            }

            for file_type, extensions in expected_extensions.items():
                if any(sig_type == file_type for sig, sig_type in self.FILE_SIGNATURES.items()
                       if header.startswith(sig)):
                    if extension and extension not in extensions:
                        result.findings.append(self._create_finding(
                            title="Extension Mismatch",
                            description=f"File appears to be {file_type} but has {extension} extension",
                            severity=Severity.MEDIUM,
                            evidence=f"Actual type: {file_type}, Extension: {extension}",
                        ))
                        result.suggestions.append("Rename file with correct extension")

        except Exception as e:
            result.error = str(e)

        return result

    async def _extract_strings(self, target: str, **kwargs) -> AnalysisResult:
        """Extract and analyze strings from binary"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            with open(target, 'rb') as f:
                data = f.read()

            # Extract ASCII strings (4+ chars)
            ascii_pattern = rb'[\x20-\x7e]{4,}'
            strings = re.findall(ascii_pattern, data)

            # Extract Unicode strings
            unicode_strings = []
            for match in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
                unicode_strings.append(match.group().decode('utf-16-le', errors='ignore'))

            all_strings = [s.decode('ascii', errors='ignore') for s in strings] + unicode_strings

            # Check for interesting patterns
            interesting_found = []
            for s in all_strings:
                for pattern in self.INTERESTING_STRINGS:
                    matches = re.findall(pattern, s, re.IGNORECASE)
                    interesting_found.extend(matches)

            # Deduplicate and report
            interesting_found = list(set(interesting_found))

            if interesting_found:
                result.findings.append(self._create_finding(
                    title="Interesting Strings Found",
                    description=f"Found {len(interesting_found)} potentially interesting strings",
                    severity=Severity.MEDIUM,
                    evidence="\n".join(interesting_found[:20]),
                    tools=["strings", "grep"]
                ))

                # Check specifically for flags
                flag_pattern = r'(?:flag|CTF)\{[^}]+\}'
                for s in interesting_found:
                    if re.match(flag_pattern, s, re.IGNORECASE):
                        result.findings.append(self._create_finding(
                            title="FLAG FOUND!",
                            description="Flag pattern detected in strings",
                            severity=Severity.CRITICAL,
                            evidence=s,
                        ))

            result.raw_data['string_count'] = len(all_strings)
            result.raw_data['interesting_strings'] = interesting_found

        except Exception as e:
            result.error = str(e)

        return result

    async def _extract_metadata(self, target: str, **kwargs) -> AnalysisResult:
        """Extract file metadata"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            path = Path(target)
            stat = path.stat()

            result.findings.append(self._create_finding(
                title="File Metadata",
                description="Basic file information",
                severity=Severity.INFO,
                evidence=f"Size: {stat.st_size} bytes\n"
                        f"Modified: {stat.st_mtime}\n"
                        f"Created: {stat.st_ctime}",
            ))

            # For images, try to extract EXIF
            if path.suffix.lower() in ['.jpg', '.jpeg', '.png', '.gif', '.tiff']:
                result.suggestions.append("Use exiftool for detailed metadata")
                result.suggestions.append("Check for hidden data in EXIF fields")

            # For PDFs
            if path.suffix.lower() == '.pdf':
                result.suggestions.append("Use pdfinfo for PDF metadata")
                result.suggestions.append("Check embedded files with pdf-parser")

        except Exception as e:
            result.error = str(e)

        return result

    async def _check_hidden_data(self, target: str, **kwargs) -> AnalysisResult:
        """Check for hidden or appended data"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            with open(target, 'rb') as f:
                data = f.read()

            # Check for embedded files
            embedded_signatures = []
            for i in range(1, len(data) - 16):
                chunk = data[i:i+16]
                for signature, file_type in self.FILE_SIGNATURES.items():
                    if chunk.startswith(signature):
                        embedded_signatures.append((i, file_type))

            if embedded_signatures:
                result.findings.append(self._create_finding(
                    title="Embedded Files Detected",
                    description=f"Found {len(embedded_signatures)} embedded file signatures",
                    severity=Severity.HIGH,
                    evidence="\n".join([f"Offset {off}: {ft}" for off, ft in embedded_signatures[:10]]),
                    tools=["binwalk", "foremost", "dd"]
                ))
                result.suggestions.append(f"Extract with: binwalk -e {target}")
                result.suggestions.append("Or manually: dd if=file bs=1 skip=OFFSET of=extracted")

            # Check for data after file end markers
            end_markers = {
                b'\xff\xd9': 'JPEG',  # JPEG end
                b'IEND': 'PNG',  # PNG end chunk
                b'%%EOF': 'PDF',  # PDF end
            }

            for marker, file_type in end_markers.items():
                idx = data.find(marker)
                if idx != -1:
                    marker_end = idx + len(marker)
                    if marker_end < len(data) - 10:  # Significant data after marker
                        trailing_data = data[marker_end:marker_end + 100]
                        result.findings.append(self._create_finding(
                            title=f"Data After {file_type} End Marker",
                            description=f"Found {len(data) - marker_end} bytes after end marker",
                            severity=Severity.HIGH,
                            evidence=f"Trailing data preview: {trailing_data[:50].hex()}",
                            tools=["binwalk", "hexdump"]
                        ))
                        result.suggestions.append(f"Extract trailing data starting at offset {marker_end}")

            # Check for ZIP at end (common steganography technique)
            if b'PK' in data[-65536:]:  # Check last 64KB
                pk_idx = data.rfind(b'PK\x03\x04')
                if pk_idx > 0:
                    result.findings.append(self._create_finding(
                        title="ZIP Archive Appended",
                        description="Found ZIP signature at end of file",
                        severity=Severity.HIGH,
                        evidence=f"ZIP starts at offset {pk_idx}",
                        tools=["unzip", "7z"]
                    ))
                    result.suggestions.append(f"Try: unzip {target}")

        except Exception as e:
            result.error = str(e)

        return result

    async def _hex_analysis(self, target: str, **kwargs) -> AnalysisResult:
        """Perform hex dump analysis"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            with open(target, 'rb') as f:
                # Read first 256 bytes for header analysis
                header = f.read(256)

                # Read last 256 bytes for trailer analysis
                f.seek(-min(256, os.path.getsize(target)), 2)
                trailer = f.read()

            # Format hex dump of header
            hex_lines = []
            for i in range(0, min(len(header), 128), 16):
                hex_part = ' '.join(f'{b:02x}' for b in header[i:i+16])
                ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in header[i:i+16])
                hex_lines.append(f"{i:08x}  {hex_part:<48}  {ascii_part}")

            result.findings.append(self._create_finding(
                title="File Header (Hex)",
                description="First 128 bytes of file",
                severity=Severity.INFO,
                evidence="\n".join(hex_lines),
                tools=["xxd", "hexdump", "HxD"]
            ))

            # Look for interesting patterns in raw bytes
            patterns = [
                (b'flag', "Flag keyword"),
                (b'pass', "Password reference"),
                (b'secret', "Secret keyword"),
                (b'key', "Key reference"),
            ]

            with open(target, 'rb') as f:
                data = f.read()

            for pattern, description in patterns:
                idx = data.lower().find(pattern)
                if idx != -1:
                    context = data[max(0, idx-10):idx+50]
                    result.findings.append(self._create_finding(
                        title=f"Found: {description}",
                        description=f"At offset 0x{idx:x}",
                        severity=Severity.MEDIUM,
                        evidence=f"Context: {context}",
                    ))

        except Exception as e:
            result.error = str(e)

        return result

    async def _analyze_archive(self, target: str, **kwargs) -> AnalysisResult:
        """Analyze archive contents"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            import zipfile

            if zipfile.is_zipfile(target):
                with zipfile.ZipFile(target, 'r') as zf:
                    files = zf.namelist()

                    result.findings.append(self._create_finding(
                        title="ZIP Archive Contents",
                        description=f"Contains {len(files)} files",
                        severity=Severity.INFO,
                        evidence="\n".join(files[:20]),
                    ))

                    # Check for interesting files
                    interesting = ['flag', 'secret', 'password', 'key', '.txt', '.py', '.php']
                    for f in files:
                        if any(i in f.lower() for i in interesting):
                            result.findings.append(self._create_finding(
                                title="Interesting File in Archive",
                                description=f"Found: {f}",
                                severity=Severity.MEDIUM,
                                evidence=f,
                            ))

                    # Check for password protection
                    for info in zf.infolist():
                        if info.flag_bits & 0x1:  # Encrypted
                            result.findings.append(self._create_finding(
                                title="Password Protected Archive",
                                description=f"File {info.filename} is encrypted",
                                severity=Severity.MEDIUM,
                                evidence=f"Encrypted file: {info.filename}",
                                tools=["john", "fcrackzip", "zip2john"]
                            ))
                            result.suggestions.append("Try: fcrackzip -u -D -p wordlist.txt archive.zip")
                            break

        except Exception as e:
            result.suggestions.append(f"Archive analysis failed: {e}")

        return result

    async def _get_ai_forensics_help(self, target: str, findings: List[Finding]) -> List[str]:
        """Get AI suggestions for forensics analysis"""
        if not findings:
            return []

        findings_summary = "\n".join([f"- {f.title}: {f.description}" for f in findings])
        prompt = f"""
Based on these forensics findings for file {target}:
{findings_summary}

Suggest 3-5 specific next steps for CTF forensics analysis.
Focus on extraction techniques and flag discovery.
Be concise - one line per suggestion.
"""
        try:
            response = await self.ai.query(prompt)
            if response.success:
                lines = response.content.strip().split("\n")
                return [line.strip("- •1234567890.").strip() for line in lines if line.strip()][:5]
        except:
            pass

        return []
