"""
Steganography Analyzer
Detects and extracts hidden data from images and other media.
"""

import os
import re
from pathlib import Path
from typing import Dict, List, Any, Optional
import asyncio
import subprocess

from .base import BaseAnalyzer, AnalysisResult, Finding, Severity


class SteganographyAnalyzer(BaseAnalyzer):
    """
    Analyzes files for steganographic content.
    """

    name = "steganography"
    description = "Steganography detection and extraction"
    categories = ["stego", "images", "audio", "hidden"]

    def get_tests(self) -> List[Dict[str, Any]]:
        """Return available steganography tests"""
        return [
            {
                "name": "lsb",
                "description": "Least Significant Bit analysis",
                "function": self._analyze_lsb,
            },
            {
                "name": "strings",
                "description": "Extract hidden strings",
                "function": self._extract_hidden_strings,
            },
            {
                "name": "metadata",
                "description": "Check EXIF and metadata",
                "function": self._check_metadata,
            },
            {
                "name": "palette",
                "description": "Analyze color palette (PNG)",
                "function": self._analyze_palette,
            },
            {
                "name": "layers",
                "description": "Check for hidden layers/channels",
                "function": self._check_layers,
            },
            {
                "name": "audio",
                "description": "Audio steganography analysis",
                "function": self._analyze_audio,
            },
            {
                "name": "tools",
                "description": "Run common stego tools",
                "function": self._run_stego_tools,
            },
            {
                "name": "full",
                "description": "Run full steganography analysis",
                "function": self.analyze,
            },
        ]

    async def analyze(self, target: str, data: Dict[str, Any] = None) -> AnalysisResult:
        """
        Perform comprehensive steganography analysis.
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

        # Determine file type and run appropriate analyses
        suffix = path.suffix.lower()

        if suffix in ['.png', '.jpg', '.jpeg', '.gif', '.bmp']:
            # Image steganography
            for func in [self._analyze_lsb, self._extract_hidden_strings,
                        self._check_metadata, self._check_layers, self._run_stego_tools]:
                try:
                    func_result = await func(target)
                    result.findings.extend(func_result.findings)
                    result.suggestions.extend(func_result.suggestions)
                except Exception as e:
                    self.logger.debug(f"Stego analysis {func.__name__} failed: {e}")

        elif suffix in ['.wav', '.mp3', '.ogg', '.flac']:
            # Audio steganography
            func_result = await self._analyze_audio(target)
            result.findings.extend(func_result.findings)
            result.suggestions.extend(func_result.suggestions)

        else:
            # Generic analysis
            func_result = await self._extract_hidden_strings(target)
            result.findings.extend(func_result.findings)
            result.suggestions.extend(func_result.suggestions)

        # Add AI suggestions
        if result.findings:
            ai_suggestions = await self._get_ai_stego_help(target, result.findings)
            result.suggestions.extend(ai_suggestions)

        return result

    async def _analyze_lsb(self, target: str, **kwargs) -> AnalysisResult:
        """Analyze Least Significant Bits for hidden data"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            from PIL import Image

            img = Image.open(target)
            pixels = list(img.getdata())

            # Extract LSBs
            lsb_bits = []
            for pixel in pixels[:10000]:  # Limit for performance
                if isinstance(pixel, tuple):
                    for channel in pixel[:3]:  # RGB
                        lsb_bits.append(channel & 1)
                else:
                    lsb_bits.append(pixel & 1)

            # Convert bits to bytes
            lsb_bytes = []
            for i in range(0, len(lsb_bits) - 8, 8):
                byte = 0
                for j in range(8):
                    byte = (byte << 1) | lsb_bits[i + j]
                lsb_bytes.append(byte)

            # Check for readable content
            lsb_data = bytes(lsb_bytes)

            # Look for flags or readable text
            readable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in lsb_bytes[:200])

            # Check for flag patterns
            flag_pattern = rb'(?:flag|CTF)\{[^}]+\}'
            matches = re.findall(flag_pattern, lsb_data, re.IGNORECASE)

            if matches:
                result.findings.append(self._create_finding(
                    title="FLAG FOUND IN LSB!",
                    description="Flag hidden in least significant bits",
                    severity=Severity.CRITICAL,
                    evidence=matches[0].decode('utf-8', errors='ignore'),
                    tools=["stegsolve", "zsteg"]
                ))
            elif any(c.isalpha() for c in readable[:50]):
                # Check if there's suspiciously high text content
                alpha_ratio = sum(1 for c in readable[:100] if c.isalpha()) / 100
                if alpha_ratio > 0.4:
                    result.findings.append(self._create_finding(
                        title="Potential LSB Hidden Data",
                        description="LSB extraction shows readable content",
                        severity=Severity.MEDIUM,
                        evidence=f"Preview: {readable[:100]}",
                        tools=["stegsolve", "zsteg", "stegpy"]
                    ))

            result.suggestions.append("Try: zsteg -a image.png")
            result.suggestions.append("Try: stegsolve for visual LSB analysis")

        except ImportError:
            result.suggestions.append("Install Pillow for LSB analysis: pip install Pillow")
        except Exception as e:
            result.error = str(e)

        return result

    async def _extract_hidden_strings(self, target: str, **kwargs) -> AnalysisResult:
        """Extract strings that might be hidden in the file"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            with open(target, 'rb') as f:
                data = f.read()

            # Look for strings after file end markers
            end_markers = [b'\xff\xd9', b'IEND', b'%%EOF']

            for marker in end_markers:
                idx = data.find(marker)
                if idx != -1:
                    after_marker = data[idx + len(marker):]
                    if after_marker:
                        # Extract readable strings
                        strings = re.findall(rb'[\x20-\x7e]{4,}', after_marker)
                        if strings:
                            result.findings.append(self._create_finding(
                                title="Hidden Strings After File End",
                                description=f"Found {len(strings)} strings after end marker",
                                severity=Severity.HIGH,
                                evidence="\n".join(s.decode('ascii', errors='ignore') for s in strings[:10]),
                            ))

                            # Check for flags
                            for s in strings:
                                if re.search(rb'flag\{|CTF\{', s, re.IGNORECASE):
                                    result.findings.append(self._create_finding(
                                        title="FLAG FOUND!",
                                        description="Flag in hidden data",
                                        severity=Severity.CRITICAL,
                                        evidence=s.decode('ascii', errors='ignore'),
                                    ))

            # Check for null-byte separated strings
            null_strings = data.split(b'\x00')
            interesting = [s for s in null_strings if len(s) > 10 and s.isascii()]
            for s in interesting:
                if re.search(rb'flag|password|secret|key', s, re.IGNORECASE):
                    result.findings.append(self._create_finding(
                        title="Interesting Hidden String",
                        description="Found in null-separated data",
                        severity=Severity.MEDIUM,
                        evidence=s.decode('ascii', errors='ignore')[:100],
                    ))

        except Exception as e:
            result.error = str(e)

        return result

    async def _check_metadata(self, target: str, **kwargs) -> AnalysisResult:
        """Check file metadata for hidden information"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            from PIL import Image
            from PIL.ExifTags import TAGS

            img = Image.open(target)

            # Get EXIF data
            exif_data = img._getexif()
            if exif_data:
                interesting_tags = ['ImageDescription', 'UserComment', 'Artist',
                                   'Copyright', 'Make', 'Model', 'Software']

                for tag_id, value in exif_data.items():
                    tag_name = TAGS.get(tag_id, str(tag_id))
                    if tag_name in interesting_tags or 'flag' in str(value).lower():
                        result.findings.append(self._create_finding(
                            title=f"EXIF: {tag_name}",
                            description="Metadata field",
                            severity=Severity.MEDIUM if 'flag' in str(value).lower() else Severity.INFO,
                            evidence=str(value)[:200],
                        ))

            # Check PNG text chunks
            if hasattr(img, 'info'):
                for key, value in img.info.items():
                    if isinstance(value, str) and len(value) > 2:
                        severity = Severity.HIGH if 'flag' in value.lower() else Severity.INFO
                        result.findings.append(self._create_finding(
                            title=f"PNG Metadata: {key}",
                            description="Text chunk in PNG",
                            severity=severity,
                            evidence=str(value)[:200],
                        ))

        except ImportError:
            result.suggestions.append("Install Pillow for metadata analysis")
        except Exception as e:
            pass  # Not all images have metadata

        # Suggest exiftool for comprehensive metadata
        result.suggestions.append("Use: exiftool -a -u image.png for full metadata")

        return result

    async def _check_layers(self, target: str, **kwargs) -> AnalysisResult:
        """Check for hidden layers or color channels"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            from PIL import Image

            img = Image.open(target)

            # Check number of channels
            if img.mode == 'RGBA':
                r, g, b, a = img.split()

                # Check alpha channel for hidden data
                alpha_pixels = list(a.getdata())
                unique_alpha = set(alpha_pixels)

                if len(unique_alpha) > 2:
                    # Alpha channel has variations - might hide data
                    result.findings.append(self._create_finding(
                        title="Complex Alpha Channel",
                        description=f"Alpha channel has {len(unique_alpha)} unique values",
                        severity=Severity.MEDIUM,
                        evidence="May contain hidden data in transparency",
                        tools=["stegsolve", "GIMP"]
                    ))
                    result.suggestions.append("View alpha channel separately in image editor")

            # Check for single-color layers
            if img.mode in ['RGB', 'RGBA']:
                channels = img.split()
                channel_names = ['Red', 'Green', 'Blue', 'Alpha'][:len(channels)]

                for name, channel in zip(channel_names, channels):
                    # Check for unusual patterns
                    hist = channel.histogram()
                    non_zero = sum(1 for h in hist if h > 0)

                    if non_zero < 10:
                        result.findings.append(self._create_finding(
                            title=f"Suspicious {name} Channel",
                            description=f"Only {non_zero} unique values",
                            severity=Severity.MEDIUM,
                            evidence="Limited color range may indicate hidden data",
                        ))

            result.suggestions.append("Use stegsolve to analyze each color plane")
            result.suggestions.append("Try XOR between color channels")

        except ImportError:
            result.suggestions.append("Install Pillow for layer analysis")
        except Exception as e:
            result.error = str(e)

        return result

    async def _analyze_palette(self, target: str, **kwargs) -> AnalysisResult:
        """Analyze color palette for hidden data"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            from PIL import Image

            img = Image.open(target)

            if img.mode == 'P':  # Palette mode
                palette = img.getpalette()

                if palette:
                    # Check for suspicious palette entries
                    result.findings.append(self._create_finding(
                        title="Palette-based Image",
                        description=f"Image uses {len(set(img.getdata()))} colors from palette",
                        severity=Severity.INFO,
                        evidence="Palette images can hide data in unused palette entries",
                    ))

                    # Check palette order for patterns
                    palette_rgb = [(palette[i], palette[i+1], palette[i+2])
                                  for i in range(0, len(palette), 3)]

                    # Look for ASCII in palette values
                    palette_bytes = bytes(palette)
                    if any(32 <= b < 127 for b in palette_bytes):
                        readable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in palette_bytes[:50])
                        result.findings.append(self._create_finding(
                            title="Readable Data in Palette",
                            description="Palette contains ASCII-range values",
                            severity=Severity.MEDIUM,
                            evidence=f"Preview: {readable}",
                        ))

        except ImportError:
            result.suggestions.append("Install Pillow for palette analysis")
        except Exception as e:
            pass

        return result

    async def _analyze_audio(self, target: str, **kwargs) -> AnalysisResult:
        """Analyze audio files for steganography"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        result.suggestions.append("Use: sonic-visualizer to view spectrogram")
        result.suggestions.append("Check spectrogram for visual patterns/text")
        result.suggestions.append("Try: steghide extract -sf audio.wav")
        result.suggestions.append("Use: deepsound for deep sound analysis")
        result.suggestions.append("Try: audacity to analyze waveform")

        # Check file for obvious hidden data
        try:
            with open(target, 'rb') as f:
                data = f.read()

            # Look for strings at end of audio
            strings = re.findall(rb'[\x20-\x7e]{8,}', data[-10000:])
            if strings:
                for s in strings:
                    if not any(x in s for x in [b'INFO', b'RIFF', b'fmt ', b'data']):
                        result.findings.append(self._create_finding(
                            title="Hidden String in Audio",
                            description="Found readable string in audio file",
                            severity=Severity.MEDIUM,
                            evidence=s.decode('ascii', errors='ignore')[:100],
                        ))

        except Exception as e:
            result.error = str(e)

        return result

    async def _run_stego_tools(self, target: str, **kwargs) -> AnalysisResult:
        """Attempt to run common stego extraction tools"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Tools to try (in order of likelihood)
        tools = [
            ("zsteg", ["-a", target]),
            ("steghide", ["extract", "-sf", target, "-p", "", "-f"]),
            ("stegseek", [target, "-wl", "/usr/share/wordlists/rockyou.txt"]),
        ]

        for tool_name, args in tools:
            try:
                proc = await asyncio.create_subprocess_exec(
                    tool_name, *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)

                output = stdout.decode('utf-8', errors='ignore')
                if output and 'flag' in output.lower():
                    result.findings.append(self._create_finding(
                        title=f"{tool_name} Found Data",
                        description=f"Tool {tool_name} extracted data",
                        severity=Severity.HIGH,
                        evidence=output[:500],
                    ))
                elif output:
                    result.raw_data[tool_name] = output[:1000]

            except FileNotFoundError:
                result.suggestions.append(f"Install {tool_name} for additional analysis")
            except asyncio.TimeoutError:
                pass
            except Exception as e:
                pass

        # Common password attempts for steghide
        common_passwords = ['', 'password', 'secret', 'hidden', 'flag', 'ctf', 'stego']
        result.suggestions.append(f"Try steghide with passwords: {', '.join(common_passwords)}")

        return result

    async def _get_ai_stego_help(self, target: str, findings: List[Finding]) -> List[str]:
        """Get AI suggestions for steganography analysis"""
        if not findings:
            return []

        findings_summary = "\n".join([f"- {f.title}: {f.description}" for f in findings])
        prompt = f"""
Based on these steganography findings for {target}:
{findings_summary}

Suggest 3-5 specific techniques or tools to extract hidden data.
Focus on CTF-relevant techniques.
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
