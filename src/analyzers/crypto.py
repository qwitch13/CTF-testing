"""
Cryptography Analyzer
Analyzes and attempts to crack cryptographic challenges.
"""

import base64
import hashlib
import re
import string
from typing import Dict, List, Any, Optional, Tuple
from collections import Counter

from .base import BaseAnalyzer, AnalysisResult, Finding, Severity


class CryptoAnalyzer(BaseAnalyzer):
    """
    Analyzes cryptographic challenges and attempts common attacks.
    """

    name = "crypto"
    description = "Cryptography analysis and cracking"
    categories = ["crypto", "encoding", "hashing", "cipher"]

    # Common hash patterns
    HASH_PATTERNS = {
        r"^[a-f0-9]{32}$": ("MD5", 32),
        r"^[a-f0-9]{40}$": ("SHA-1", 40),
        r"^[a-f0-9]{64}$": ("SHA-256", 64),
        r"^[a-f0-9]{128}$": ("SHA-512", 128),
        r"^\$2[ayb]\$.{56}$": ("bcrypt", None),
        r"^\$1\$[a-zA-Z0-9./]{8}\$[a-zA-Z0-9./]{22}$": ("MD5 Crypt", None),
        r"^\$6\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{86}$": ("SHA-512 Crypt", None),
    }

    # English letter frequency for frequency analysis
    ENGLISH_FREQ = {
        'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0,
        'n': 6.7, 's': 6.3, 'h': 6.1, 'r': 6.0, 'd': 4.3,
        'l': 4.0, 'c': 2.8, 'u': 2.8, 'm': 2.4, 'w': 2.4,
        'f': 2.2, 'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5,
        'v': 1.0, 'k': 0.8, 'j': 0.15, 'x': 0.15, 'q': 0.10, 'z': 0.07
    }

    def get_tests(self) -> List[Dict[str, Any]]:
        """Return available crypto tests"""
        return [
            {
                "name": "identify",
                "description": "Identify encoding/cipher type",
                "function": self._identify_crypto,
            },
            {
                "name": "decode_base64",
                "description": "Decode Base64",
                "function": self._decode_base64,
            },
            {
                "name": "decode_hex",
                "description": "Decode Hexadecimal",
                "function": self._decode_hex,
            },
            {
                "name": "caesar",
                "description": "Try all Caesar cipher rotations",
                "function": self._crack_caesar,
            },
            {
                "name": "rot13",
                "description": "Apply ROT13",
                "function": self._decode_rot13,
            },
            {
                "name": "vigenere",
                "description": "Attempt Vigenere cipher analysis",
                "function": self._analyze_vigenere,
            },
            {
                "name": "xor",
                "description": "XOR analysis with common keys",
                "function": self._analyze_xor,
            },
            {
                "name": "hash_identify",
                "description": "Identify hash type",
                "function": self._identify_hash,
            },
            {
                "name": "hash_crack",
                "description": "Attempt to crack common hashes",
                "function": self._crack_hash,
            },
            {
                "name": "full",
                "description": "Run full crypto analysis",
                "function": self.analyze,
            },
        ]

    async def analyze(self, target: str, data: Dict[str, Any] = None) -> AnalysisResult:
        """
        Analyze text/data for cryptographic content.
        Target here is the ciphertext or encoded string.
        """
        result = AnalysisResult(
            analyzer_name=self.name,
            target=target,
            success=True
        )

        # Try to identify the encoding/cipher
        identification = await self._identify_crypto(target)
        result.findings.extend(identification.findings)
        result.suggestions.extend(identification.suggestions)

        # Try common decodings
        for decode_func in [self._decode_base64, self._decode_hex, self._decode_rot13]:
            try:
                decode_result = await decode_func(target)
                if decode_result.findings:
                    result.findings.extend(decode_result.findings)
            except:
                pass

        # If looks like a hash, identify it
        if self._looks_like_hash(target):
            hash_result = await self._identify_hash(target)
            result.findings.extend(hash_result.findings)
            result.suggestions.extend(hash_result.suggestions)

        # Try Caesar if it looks like substitution cipher
        if self._looks_like_text(target):
            caesar_result = await self._crack_caesar(target)
            result.findings.extend(caesar_result.findings)

        return result

    async def _identify_crypto(self, target: str, **kwargs) -> AnalysisResult:
        """Identify the type of encoding or cipher"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        identifications = []

        # Check for Base64
        if self._is_base64(target):
            identifications.append(("Base64", "High"))
            result.suggestions.append("Try: base64 -d or echo 'string' | base64 -d")

        # Check for Base32
        if re.match(r'^[A-Z2-7]+=*$', target):
            identifications.append(("Base32", "Medium"))

        # Check for Hex
        if re.match(r'^[0-9a-fA-F]+$', target) and len(target) % 2 == 0:
            identifications.append(("Hexadecimal", "High"))
            result.suggestions.append("Try: echo 'string' | xxd -r -p")

        # Check for Binary
        if re.match(r'^[01\s]+$', target):
            identifications.append(("Binary", "High"))

        # Check for URL encoding
        if '%' in target and re.search(r'%[0-9A-Fa-f]{2}', target):
            identifications.append(("URL Encoded", "High"))

        # Check for hashes
        for pattern, (hash_type, length) in self.HASH_PATTERNS.items():
            if re.match(pattern, target.lower()):
                identifications.append((f"{hash_type} Hash", "High"))
                result.suggestions.append(f"Try cracking with hashcat or john")
                result.suggestions.append(f"Check online hash databases (crackstation, hashes.org)")

        # Check for JWT
        if target.count('.') == 2 and all(self._is_base64(part) for part in target.split('.')):
            identifications.append(("JWT Token", "High"))
            result.suggestions.append("Decode at jwt.io")
            result.suggestions.append("Try 'none' algorithm attack")
            result.suggestions.append("Try weak secret brute force with jwt_tool")

        # Check for Morse code
        if re.match(r'^[\.\-\s/]+$', target):
            identifications.append(("Morse Code", "High"))

        # Check for potential substitution cipher
        if target.isalpha() or (target.replace(' ', '').isalpha()):
            freq = self._frequency_analysis(target)
            if freq:
                identifications.append(("Possible Substitution Cipher", "Medium"))
                result.suggestions.append("Try frequency analysis")
                result.suggestions.append("Try Caesar cipher (ROT1-25)")

        for encoding, confidence in identifications:
            result.findings.append(self._create_finding(
                title=f"Identified: {encoding}",
                description=f"Confidence: {confidence}",
                severity=Severity.INFO,
                evidence=target[:100],
            ))

        return result

    async def _decode_base64(self, target: str, **kwargs) -> AnalysisResult:
        """Decode Base64"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Try standard base64
        try:
            # Handle potential padding issues
            padded = target + '=' * (4 - len(target) % 4) if len(target) % 4 else target
            decoded = base64.b64decode(padded).decode('utf-8', errors='replace')

            if self._is_readable(decoded):
                result.findings.append(self._create_finding(
                    title="Base64 Decoded",
                    description="Successfully decoded Base64 content",
                    severity=Severity.INFO,
                    evidence=f"Decoded: {decoded[:200]}",
                ))

                # Check if decoded content contains flag
                if self._contains_flag(decoded):
                    result.findings.append(self._create_finding(
                        title="Potential Flag Found!",
                        description="Decoded content contains flag pattern",
                        severity=Severity.CRITICAL,
                        evidence=decoded,
                    ))
        except:
            pass

        # Try URL-safe base64
        try:
            decoded = base64.urlsafe_b64decode(target + '==').decode('utf-8', errors='replace')
            if self._is_readable(decoded) and decoded != target:
                result.findings.append(self._create_finding(
                    title="URL-safe Base64 Decoded",
                    description="Successfully decoded URL-safe Base64",
                    severity=Severity.INFO,
                    evidence=f"Decoded: {decoded[:200]}",
                ))
        except:
            pass

        return result

    async def _decode_hex(self, target: str, **kwargs) -> AnalysisResult:
        """Decode Hexadecimal"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        try:
            # Remove common hex prefixes
            hex_str = target.replace('0x', '').replace('\\x', '').replace(' ', '')

            if re.match(r'^[0-9a-fA-F]+$', hex_str) and len(hex_str) % 2 == 0:
                decoded = bytes.fromhex(hex_str).decode('utf-8', errors='replace')

                if self._is_readable(decoded):
                    result.findings.append(self._create_finding(
                        title="Hex Decoded",
                        description="Successfully decoded hexadecimal",
                        severity=Severity.INFO,
                        evidence=f"Decoded: {decoded[:200]}",
                    ))

                    if self._contains_flag(decoded):
                        result.findings.append(self._create_finding(
                            title="Potential Flag Found!",
                            description="Decoded hex contains flag pattern",
                            severity=Severity.CRITICAL,
                            evidence=decoded,
                        ))
        except:
            pass

        return result

    async def _decode_rot13(self, target: str, **kwargs) -> AnalysisResult:
        """Apply ROT13"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        decoded = self._rotate(target, 13)
        result.findings.append(self._create_finding(
            title="ROT13 Result",
            description="Applied ROT13 rotation",
            severity=Severity.INFO,
            evidence=f"Result: {decoded}",
        ))

        if self._contains_flag(decoded):
            result.findings.append(self._create_finding(
                title="Flag Found with ROT13!",
                description="ROT13 decoded flag",
                severity=Severity.CRITICAL,
                evidence=decoded,
            ))

        return result

    async def _crack_caesar(self, target: str, **kwargs) -> AnalysisResult:
        """Try all Caesar cipher rotations"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        best_candidates = []

        for rotation in range(1, 26):
            decoded = self._rotate(target, rotation)

            # Score based on English letter frequency and common words
            score = self._score_english(decoded)

            # Check for flag pattern
            if self._contains_flag(decoded):
                result.findings.append(self._create_finding(
                    title=f"Flag Found with ROT{rotation}!",
                    description=f"Caesar cipher cracked",
                    severity=Severity.CRITICAL,
                    evidence=decoded,
                ))
                return result

            if score > 0.5:  # Threshold for "looks like English"
                best_candidates.append((rotation, decoded, score))

        # Show top candidates
        best_candidates.sort(key=lambda x: x[2], reverse=True)
        for rotation, decoded, score in best_candidates[:3]:
            result.findings.append(self._create_finding(
                title=f"Caesar ROT{rotation} (score: {score:.2f})",
                description="Possible plaintext",
                severity=Severity.INFO,
                evidence=decoded[:100],
            ))

        return result

    async def _analyze_vigenere(self, target: str, **kwargs) -> AnalysisResult:
        """Analyze potential Vigenere cipher"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Estimate key length using Kasiski examination
        key_lengths = self._estimate_vigenere_key_length(target)

        if key_lengths:
            result.findings.append(self._create_finding(
                title="Vigenere Key Length Analysis",
                description=f"Probable key lengths: {key_lengths[:5]}",
                severity=Severity.INFO,
                evidence=f"Most likely key lengths based on repeated sequences",
            ))
            result.suggestions.append("Use dcode.fr or CyberChef for Vigenere analysis")
            result.suggestions.append(f"Try key lengths: {key_lengths[:3]}")

        return result

    async def _analyze_xor(self, target: str, **kwargs) -> AnalysisResult:
        """XOR analysis with common keys"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Try single-byte XOR
        try:
            if re.match(r'^[0-9a-fA-F]+$', target):
                data = bytes.fromhex(target)
            else:
                data = target.encode()

            for key in range(256):
                decoded = bytes([b ^ key for b in data])
                try:
                    decoded_str = decoded.decode('utf-8')
                    if self._is_readable(decoded_str) and self._score_english(decoded_str) > 0.6:
                        result.findings.append(self._create_finding(
                            title=f"Single-byte XOR with key 0x{key:02x}",
                            description="XOR decryption successful",
                            severity=Severity.MEDIUM,
                            evidence=decoded_str[:100],
                        ))

                        if self._contains_flag(decoded_str):
                            result.findings.append(self._create_finding(
                                title="Flag Found with XOR!",
                                description=f"Key: 0x{key:02x}",
                                severity=Severity.CRITICAL,
                                evidence=decoded_str,
                            ))
                            return result
                except:
                    pass
        except:
            pass

        return result

    async def _identify_hash(self, target: str, **kwargs) -> AnalysisResult:
        """Identify hash type"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        for pattern, (hash_type, length) in self.HASH_PATTERNS.items():
            if re.match(pattern, target.lower()):
                result.findings.append(self._create_finding(
                    title=f"Hash Identified: {hash_type}",
                    description=f"Length: {len(target)} characters",
                    severity=Severity.INFO,
                    evidence=target,
                ))
                result.suggestions.append(f"hashcat -m <mode> -a 0 hash.txt wordlist.txt")
                result.suggestions.append("Check crackstation.net or hashes.org")
                break

        return result

    async def _crack_hash(self, target: str, **kwargs) -> AnalysisResult:
        """Attempt to crack common hashes with wordlist"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Common CTF passwords to try
        common_passwords = [
            "password", "admin", "root", "flag", "ctf", "secret",
            "123456", "password123", "letmein", "welcome", "admin123",
            "test", "guest", "master", "login", "pass", "12345678"
        ]

        target_lower = target.lower()

        # Try MD5
        if len(target) == 32:
            for password in common_passwords:
                if hashlib.md5(password.encode()).hexdigest() == target_lower:
                    result.findings.append(self._create_finding(
                        title="MD5 Hash Cracked!",
                        description=f"Password found",
                        severity=Severity.CRITICAL,
                        evidence=f"Hash: {target} = {password}",
                    ))
                    return result

        # Try SHA-1
        if len(target) == 40:
            for password in common_passwords:
                if hashlib.sha1(password.encode()).hexdigest() == target_lower:
                    result.findings.append(self._create_finding(
                        title="SHA-1 Hash Cracked!",
                        description=f"Password found",
                        severity=Severity.CRITICAL,
                        evidence=f"Hash: {target} = {password}",
                    ))
                    return result

        # Try SHA-256
        if len(target) == 64:
            for password in common_passwords:
                if hashlib.sha256(password.encode()).hexdigest() == target_lower:
                    result.findings.append(self._create_finding(
                        title="SHA-256 Hash Cracked!",
                        description=f"Password found",
                        severity=Severity.CRITICAL,
                        evidence=f"Hash: {target} = {password}",
                    ))
                    return result

        result.suggestions.append("Hash not in common wordlist - try larger wordlists")
        result.suggestions.append("Recommended: rockyou.txt, SecLists")

        return result

    # Helper methods
    def _is_base64(self, s: str) -> bool:
        """Check if string looks like Base64"""
        if len(s) % 4 != 0 and '=' not in s:
            return False
        return bool(re.match(r'^[A-Za-z0-9+/]+=*$', s))

    def _is_readable(self, s: str) -> bool:
        """Check if string is readable ASCII"""
        printable_ratio = sum(1 for c in s if c in string.printable) / max(len(s), 1)
        return printable_ratio > 0.8

    def _looks_like_hash(self, s: str) -> bool:
        """Check if string looks like a hash"""
        return any(re.match(pattern, s.lower()) for pattern in self.HASH_PATTERNS.keys())

    def _looks_like_text(self, s: str) -> bool:
        """Check if string looks like text (for substitution ciphers)"""
        alpha_ratio = sum(1 for c in s if c.isalpha()) / max(len(s), 1)
        return alpha_ratio > 0.7

    def _contains_flag(self, s: str) -> bool:
        """Check if string contains a flag pattern"""
        flag_patterns = [r"flag\{", r"CTF\{", r"[A-Z]+\{[^}]+\}"]
        return any(re.search(pattern, s, re.IGNORECASE) for pattern in flag_patterns)

    def _rotate(self, text: str, n: int) -> str:
        """Rotate text by n positions (Caesar cipher)"""
        result = []
        for char in text:
            if char.isalpha():
                base = ord('A') if char.isupper() else ord('a')
                result.append(chr((ord(char) - base + n) % 26 + base))
            else:
                result.append(char)
        return ''.join(result)

    def _frequency_analysis(self, text: str) -> Dict[str, float]:
        """Perform frequency analysis on text"""
        text = text.lower()
        total = sum(1 for c in text if c.isalpha())
        if total == 0:
            return {}

        freq = Counter(c for c in text if c.isalpha())
        return {char: count / total * 100 for char, count in freq.items()}

    def _score_english(self, text: str) -> float:
        """Score how likely text is English (0-1)"""
        if not text:
            return 0

        # Check for common English words
        common_words = ['the', 'and', 'is', 'in', 'to', 'of', 'a', 'for', 'on', 'flag']
        text_lower = text.lower()
        word_score = sum(1 for word in common_words if word in text_lower) / len(common_words)

        # Check letter frequency
        freq = self._frequency_analysis(text)
        if not freq:
            return 0

        freq_score = 0
        for char, expected in self.ENGLISH_FREQ.items():
            actual = freq.get(char, 0)
            freq_score += 1 - min(abs(expected - actual) / expected, 1) if expected > 0 else 0
        freq_score /= len(self.ENGLISH_FREQ)

        return (word_score + freq_score) / 2

    def _estimate_vigenere_key_length(self, text: str) -> List[int]:
        """Estimate Vigenere key length using Kasiski examination"""
        text = ''.join(c.upper() for c in text if c.isalpha())

        # Find repeated sequences
        distances = []
        for seq_len in range(3, 6):
            for i in range(len(text) - seq_len):
                seq = text[i:i + seq_len]
                for j in range(i + seq_len, len(text) - seq_len):
                    if text[j:j + seq_len] == seq:
                        distances.append(j - i)

        if not distances:
            return []

        # Find common factors
        from math import gcd
        from functools import reduce
        factors = Counter()
        for d in distances:
            for f in range(2, min(d + 1, 20)):
                if d % f == 0:
                    factors[f] += 1

        return [f for f, _ in factors.most_common(5)]
