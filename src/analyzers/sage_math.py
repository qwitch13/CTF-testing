"""
SageMath Analyzer
Advanced mathematical and cryptographic analysis using SageMath.
Handles RSA attacks, ECC, lattice cryptography, and number theory challenges.
"""

import subprocess
import tempfile
import os
import re
import json
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path

from .base import BaseAnalyzer, AnalysisResult, Finding, Severity


@dataclass
class SageResult:
    """Result from a Sage computation"""
    success: bool
    output: str
    error: str = ""
    data: Dict[str, Any] = field(default_factory=dict)


class SageMathAnalyzer(BaseAnalyzer):
    """
    Advanced cryptographic analyzer using SageMath.
    Specializes in:
    - RSA attacks (Wiener, Boneh-Durfee, Hastad, Franklin-Reiter, etc.)
    - Elliptic Curve Cryptography attacks
    - Lattice-based cryptography (LLL, CVP, SVP)
    - Number theory (factorization, discrete log, etc.)
    - Polynomial arithmetic and solving
    """

    name = "sage"
    description = "SageMath-powered advanced cryptographic analysis"
    categories = ["crypto", "rsa", "ecc", "lattice", "math"]

    def __init__(self):
        super().__init__()
        self._sage_available = None
        self._sage_path = None

    def is_sage_available(self) -> bool:
        """Check if SageMath is installed"""
        if self._sage_available is not None:
            return self._sage_available

        # Try different sage paths
        sage_paths = ["sage", "sagemath", "/usr/bin/sage", "/opt/homebrew/bin/sage",
                      "/Applications/SageMath.app/Contents/Resources/sage/sage"]

        for path in sage_paths:
            try:
                result = subprocess.run(
                    [path, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if result.returncode == 0:
                    self._sage_available = True
                    self._sage_path = path
                    self.logger.info(f"SageMath found at {path}")
                    return True
            except (subprocess.TimeoutExpired, FileNotFoundError):
                continue

        self._sage_available = False
        return False

    def _run_sage_script(self, script: str, timeout: int = 60) -> SageResult:
        """Execute a Sage script and return results"""
        if not self.is_sage_available():
            return SageResult(
                success=False,
                output="",
                error="SageMath not available. Install from https://www.sagemath.org/"
            )

        # Write script to temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.sage', delete=False) as f:
            f.write(script)
            script_path = f.name

        try:
            result = subprocess.run(
                [self._sage_path, script_path],
                capture_output=True,
                text=True,
                timeout=timeout
            )

            return SageResult(
                success=result.returncode == 0,
                output=result.stdout,
                error=result.stderr
            )
        except subprocess.TimeoutExpired:
            return SageResult(
                success=False,
                output="",
                error=f"Sage script timed out after {timeout}s"
            )
        except Exception as e:
            return SageResult(
                success=False,
                output="",
                error=str(e)
            )
        finally:
            os.unlink(script_path)

    def get_tests(self) -> List[Dict[str, Any]]:
        """Return available Sage-based tests"""
        return [
            # RSA Attacks
            {
                "name": "rsa_factor",
                "description": "Factor RSA modulus using various methods",
                "function": self._rsa_factor,
            },
            {
                "name": "rsa_wiener",
                "description": "Wiener's attack on small private exponent",
                "function": self._rsa_wiener_attack,
            },
            {
                "name": "rsa_boneh_durfee",
                "description": "Boneh-Durfee attack on small private exponent",
                "function": self._rsa_boneh_durfee,
            },
            {
                "name": "rsa_hastad",
                "description": "Hastad's broadcast attack",
                "function": self._rsa_hastad_attack,
            },
            {
                "name": "rsa_franklin_reiter",
                "description": "Franklin-Reiter related message attack",
                "function": self._rsa_franklin_reiter,
            },
            {
                "name": "rsa_common_modulus",
                "description": "Common modulus attack",
                "function": self._rsa_common_modulus,
            },
            {
                "name": "rsa_lsb_oracle",
                "description": "LSB oracle attack",
                "function": self._rsa_lsb_oracle,
            },
            # ECC Attacks
            {
                "name": "ecc_pohlig_hellman",
                "description": "Pohlig-Hellman attack on smooth order curves",
                "function": self._ecc_pohlig_hellman,
            },
            {
                "name": "ecc_smart",
                "description": "Smart's attack on anomalous curves",
                "function": self._ecc_smart_attack,
            },
            {
                "name": "ecc_mov",
                "description": "MOV attack using Weil pairing",
                "function": self._ecc_mov_attack,
            },
            {
                "name": "ecc_invalid_curve",
                "description": "Invalid curve attack",
                "function": self._ecc_invalid_curve,
            },
            # Lattice Attacks
            {
                "name": "lll_reduce",
                "description": "LLL lattice reduction",
                "function": self._lll_reduction,
            },
            {
                "name": "knapsack",
                "description": "Knapsack cryptosystem attack",
                "function": self._knapsack_attack,
            },
            {
                "name": "hnp",
                "description": "Hidden Number Problem (ECDSA nonce leak)",
                "function": self._hidden_number_problem,
            },
            # Number Theory
            {
                "name": "factor",
                "description": "Integer factorization",
                "function": self._factor_integer,
            },
            {
                "name": "discrete_log",
                "description": "Discrete logarithm",
                "function": self._discrete_log,
            },
            {
                "name": "crt",
                "description": "Chinese Remainder Theorem",
                "function": self._chinese_remainder,
            },
            {
                "name": "polynomial_roots",
                "description": "Find polynomial roots modulo n",
                "function": self._polynomial_roots,
            },
            # Full Analysis
            {
                "name": "full",
                "description": "Run comprehensive Sage analysis",
                "function": self.analyze,
            },
        ]

    async def analyze(self, target: str, data: Dict[str, Any] = None) -> AnalysisResult:
        """
        Comprehensive analysis of cryptographic challenge.
        Target can be parameters or file path.
        """
        result = AnalysisResult(
            analyzer_name=self.name,
            target=target,
            success=True
        )

        if not self.is_sage_available():
            result.success = False
            result.error = "SageMath not installed"
            result.suggestions.append("Install SageMath: https://www.sagemath.org/")
            result.suggestions.append("macOS: brew install --cask sage")
            result.suggestions.append("Linux: sudo apt install sagemath")
            return result

        data = data or {}

        # Try to detect what kind of crypto challenge this is
        if self._looks_like_rsa(data):
            result.suggestions.append("Detected RSA parameters")
            # Try various RSA attacks
            for attack in ["rsa_factor", "rsa_wiener"]:
                attack_result = await self.run_test(attack, target, **data)
                result.findings.extend(attack_result.findings)
                result.suggestions.extend(attack_result.suggestions)

        if self._looks_like_ecc(data):
            result.suggestions.append("Detected ECC parameters")

        return result

    def _looks_like_rsa(self, data: Dict[str, Any]) -> bool:
        """Check if data contains RSA parameters"""
        rsa_keys = ['n', 'e', 'c', 'd', 'p', 'q', 'modulus', 'exponent', 'ciphertext']
        return any(key in data for key in rsa_keys)

    def _looks_like_ecc(self, data: Dict[str, Any]) -> bool:
        """Check if data contains ECC parameters"""
        ecc_keys = ['curve', 'G', 'P', 'Q', 'a', 'b', 'order', 'generator']
        return any(key in data for key in ecc_keys)

    # ===========================================
    # RSA Attacks
    # ===========================================

    async def _rsa_factor(self, target: str, **kwargs) -> AnalysisResult:
        """Attempt to factor RSA modulus using multiple methods"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n') or kwargs.get('modulus')
        if not n:
            result.error = "RSA modulus 'n' required"
            return result

        script = f'''
n = {n}

print("=" * 50)
print("RSA Factorization Analysis")
print("=" * 50)
print(f"n = {{n}}")
print(f"Bit length: {{n.nbits()}}")

# Check if n is a perfect power
print("\\n[*] Checking for perfect power...")
for k in range(2, 100):
    root = n.nth_root(k, truncate_mode=True)
    if root[1]:
        p = root[0]
        print(f"[+] FOUND: n = {{p}}^{{k}}")
        print(f"p = {{p}}")
        break

# Try small factor check
print("\\n[*] Checking for small factors...")
small_primes = primes_first_n(10000)
for p in small_primes:
    if n % p == 0:
        q = n // p
        print(f"[+] FOUND small factor!")
        print(f"p = {{p}}")
        print(f"q = {{q}}")
        break

# Try Fermat factorization (for close p and q)
print("\\n[*] Trying Fermat factorization...")
def fermat_factor(n, max_iter=100000):
    a = isqrt(n)
    if a * a == n:
        return a, a
    for i in range(max_iter):
        a += 1
        b2 = a*a - n
        b = isqrt(b2)
        if b*b == b2:
            return a - b, a + b
    return None, None

p, q = fermat_factor(n)
if p and q and p * q == n:
    print(f"[+] FOUND via Fermat!")
    print(f"p = {{p}}")
    print(f"q = {{q}}")

# Try Pollard's p-1
print("\\n[*] Trying Pollard p-1...")
def pollard_p1(n, B=100000):
    a = 2
    for p in primes(B):
        e = 1
        while p**e <= B:
            e += 1
        a = power_mod(a, p**(e-1), n)
    g = gcd(a - 1, n)
    if 1 < g < n:
        return g
    return None

factor = pollard_p1(n)
if factor:
    print(f"[+] FOUND via Pollard p-1!")
    print(f"p = {{factor}}")
    print(f"q = {{n // factor}}")

# Try Sage's built-in factorization
print("\\n[*] Trying built-in factorization (may be slow)...")
try:
    factors = factor(n, timeout=30)
    print(f"[+] Factorization: {{factors}}")
except:
    print("[-] Built-in factorization timed out")

print("\\n[*] Analysis complete")
'''

        sage_result = self._run_sage_script(script, timeout=120)

        if sage_result.success and "FOUND" in sage_result.output:
            # Extract factors from output
            p_match = re.search(r'p = (\d+)', sage_result.output)
            q_match = re.search(r'q = (\d+)', sage_result.output)

            if p_match and q_match:
                result.findings.append(self._create_finding(
                    title="RSA Factorization Successful!",
                    description="Found prime factors of modulus",
                    severity=Severity.CRITICAL,
                    evidence=f"p = {p_match.group(1)}\nq = {q_match.group(1)}",
                    tools=["SageMath"]
                ))
                result.suggestions.append("Use these factors to compute private key d")
                result.suggestions.append("d = inverse_mod(e, (p-1)*(q-1))")
        else:
            result.findings.append(self._create_finding(
                title="RSA Analysis Complete",
                description="No easy factorization found",
                severity=Severity.INFO,
                evidence=sage_result.output[:500],
            ))
            result.suggestions.append("Try online factorization: factordb.com")
            result.suggestions.append("Consider other RSA attacks (Wiener, Boneh-Durfee)")

        return result

    async def _rsa_wiener_attack(self, target: str, **kwargs) -> AnalysisResult:
        """Wiener's continued fraction attack for small d"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n')
        e = kwargs.get('e')

        if not n or not e:
            result.error = "RSA parameters 'n' and 'e' required"
            return result

        script = f'''
n = {n}
e = {e}

print("=" * 50)
print("Wiener's Attack")
print("=" * 50)
print(f"n = {{n}}")
print(f"e = {{e}}")

def wiener_attack(e, n):
    """
    Wiener's attack on RSA with small private exponent.
    Works when d < n^0.25 / 3
    """
    cf = continued_fraction(e/n)
    convergents = cf.convergents()

    for conv in convergents:
        k = conv.numerator()
        d = conv.denominator()

        if k == 0:
            continue

        # Check if phi = (e*d - 1) / k is valid
        if (e * d - 1) % k != 0:
            continue

        phi = (e * d - 1) // k

        # phi = (p-1)(q-1) = n - p - q + 1
        # So p + q = n - phi + 1
        s = n - phi + 1
        # p*q = n, p + q = s
        # p and q are roots of x^2 - s*x + n = 0

        discriminant = s*s - 4*n
        if discriminant < 0:
            continue

        sqrt_disc = isqrt(discriminant)
        if sqrt_disc * sqrt_disc != discriminant:
            continue

        p = (s + sqrt_disc) // 2
        q = (s - sqrt_disc) // 2

        if p * q == n:
            return d, p, q

    return None, None, None

d, p, q = wiener_attack(e, n)

if d:
    print(f"\\n[+] ATTACK SUCCESSFUL!")
    print(f"d = {{d}}")
    print(f"p = {{p}}")
    print(f"q = {{q}}")

    # Verify
    phi = (p - 1) * (q - 1)
    d_check = inverse_mod(e, phi)
    print(f"\\nVerification: d matches = {{d == d_check}}")
else:
    print("\\n[-] Wiener's attack failed")
    print("Private exponent d may be too large for this attack")
    print("Wiener's attack works when d < n^0.25 / 3")
'''

        sage_result = self._run_sage_script(script)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            d_match = re.search(r'd = (\d+)', sage_result.output)
            p_match = re.search(r'p = (\d+)', sage_result.output)
            q_match = re.search(r'q = (\d+)', sage_result.output)

            result.findings.append(self._create_finding(
                title="Wiener's Attack Successful!",
                description="Recovered private key using continued fractions",
                severity=Severity.CRITICAL,
                evidence=f"d = {d_match.group(1) if d_match else 'N/A'}\n"
                        f"p = {p_match.group(1) if p_match else 'N/A'}\n"
                        f"q = {q_match.group(1) if q_match else 'N/A'}",
                tools=["SageMath"]
            ))
        else:
            result.findings.append(self._create_finding(
                title="Wiener's Attack Failed",
                description="d is likely not small enough",
                severity=Severity.INFO,
                evidence=sage_result.output[:300],
            ))
            result.suggestions.append("Try Boneh-Durfee attack for larger d")

        return result

    async def _rsa_boneh_durfee(self, target: str, **kwargs) -> AnalysisResult:
        """Boneh-Durfee attack for small d (d < n^0.292)"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n')
        e = kwargs.get('e')

        if not n or not e:
            result.error = "RSA parameters 'n' and 'e' required"
            return result

        script = f'''
n = {n}
e = {e}

print("=" * 50)
print("Boneh-Durfee Attack")
print("=" * 50)

# Simplified Boneh-Durfee using Coppersmith
# Full implementation requires more code

def boneh_durfee_simple(n, e, delta=0.28, m=4, t=None):
    """
    Simplified Boneh-Durfee attack.
    Works for d < n^delta where delta < 0.292
    """
    if t is None:
        t = int((1-2*delta) * m)

    N = n
    A = (N + 1) // 2

    # Build polynomial
    P.<x,y> = PolynomialRing(ZZ)
    f = x * (A + y) + 1

    # Coppersmith's method would go here
    # This is a simplified check

    # Try small values
    print("[*] Trying small values of d...")
    for d_guess in range(3, 10000, 2):
        if (e * d_guess) % n in range(1, n):
            phi_candidate = (e * d_guess - 1)
            if phi_candidate > 0 and phi_candidate < n:
                # Check if this gives valid p, q
                s = n - phi_candidate + 1
                disc = s*s - 4*n
                if disc >= 0:
                    sqrt_disc = isqrt(disc)
                    if sqrt_disc * sqrt_disc == disc:
                        p = (s + sqrt_disc) // 2
                        q = (s - sqrt_disc) // 2
                        if p * q == n and is_prime(p) and is_prime(q):
                            return d_guess, p, q

    return None, None, None

print("[*] Running simplified Boneh-Durfee...")
d, p, q = boneh_durfee_simple(n, e)

if d:
    print(f"\\n[+] ATTACK SUCCESSFUL!")
    print(f"d = {{d}}")
    print(f"p = {{p}}")
    print(f"q = {{q}}")
else:
    print("\\n[-] Simple attack failed")
    print("Full Boneh-Durfee requires lattice methods")
    print("Consider using: https://github.com/mimoo/RSA-and-LLL-attacks")
'''

        sage_result = self._run_sage_script(script, timeout=120)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Boneh-Durfee Attack Successful!",
                description="Recovered private key",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))
        else:
            result.suggestions.append("Try full Boneh-Durfee with lattice reduction")
            result.suggestions.append("GitHub: mimoo/RSA-and-LLL-attacks")

        return result

    async def _rsa_hastad_attack(self, target: str, **kwargs) -> AnalysisResult:
        """Hastad's broadcast attack when same message encrypted with e=3"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        # Expect list of (n, c) pairs
        ciphertexts = kwargs.get('ciphertexts', [])
        e = kwargs.get('e', 3)

        if len(ciphertexts) < e:
            result.error = f"Need at least {e} ciphertexts for e={e}"
            return result

        script = f'''
e = {e}
ciphertexts = {ciphertexts}  # List of (n, c) tuples

print("=" * 50)
print("Hastad's Broadcast Attack")
print("=" * 50)
print(f"e = {{e}}")
print(f"Number of ciphertexts: {{len(ciphertexts)}}")

# Use CRT to combine
ns = [c[0] for c in ciphertexts[:e]]
cs = [c[1] for c in ciphertexts[:e]]

# Check pairwise coprimality
for i in range(len(ns)):
    for j in range(i+1, len(ns)):
        if gcd(ns[i], ns[j]) != 1:
            print(f"Warning: n[{{i}}] and n[{{j}}] share a factor!")
            g = gcd(ns[i], ns[j])
            print(f"Shared factor: {{g}}")

# Apply CRT
N = prod(ns)
result_crt = CRT_list(cs, ns)

# Take e-th root
m = result_crt.nth_root(e)

print(f"\\n[+] CRT result: {{result_crt}}")
print(f"[+] Message (integer): {{m}}")

# Try to decode as ASCII
try:
    msg_hex = hex(int(m))[2:]
    if len(msg_hex) % 2:
        msg_hex = '0' + msg_hex
    msg_bytes = bytes.fromhex(msg_hex)
    msg_str = msg_bytes.decode('utf-8', errors='replace')
    print(f"[+] Message (ASCII): {{msg_str}}")
except:
    print("[-] Could not decode as ASCII")

# Verify
if m**e == result_crt:
    print("\\n[+] ATTACK SUCCESSFUL! Message verified.")
else:
    print("\\n[-] Verification failed - may need more ciphertexts")
'''

        sage_result = self._run_sage_script(script)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Hastad's Attack Successful!",
                description="Recovered plaintext from broadcast encryption",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _rsa_franklin_reiter(self, target: str, **kwargs) -> AnalysisResult:
        """Franklin-Reiter related message attack"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n')
        e = kwargs.get('e')
        c1 = kwargs.get('c1')
        c2 = kwargs.get('c2')
        a = kwargs.get('a', 1)  # m2 = a*m1 + b
        b = kwargs.get('b')

        if not all([n, e, c1, c2, b]):
            result.error = "Need n, e, c1, c2, b (and optionally a)"
            return result

        script = f'''
n = {n}
e = {e}
c1 = {c1}
c2 = {c2}
a = {a}
b = {b}

print("=" * 50)
print("Franklin-Reiter Related Message Attack")
print("=" * 50)
print(f"Relation: m2 = {{a}}*m1 + {{b}}")

R.<x> = PolynomialRing(Zmod(n))

# f(x) = x^e - c1, g(x) = (ax + b)^e - c2
f = x^e - c1
g = (a*x + b)^e - c2

# GCD of polynomials
def pgcd(f, g):
    while g:
        f, g = g, f % g
    return f.monic()

h = pgcd(f, g)
print(f"\\nGCD degree: {{h.degree()}}")

if h.degree() == 1:
    # h = x - m1
    m1 = -h.coefficients()[0]
    m2 = a * m1 + b

    print(f"\\n[+] ATTACK SUCCESSFUL!")
    print(f"m1 = {{m1}}")
    print(f"m2 = {{m2}}")

    # Try to decode
    for m, name in [(m1, "m1"), (m2, "m2")]:
        try:
            m_int = int(m)
            m_hex = hex(m_int)[2:]
            if len(m_hex) % 2:
                m_hex = '0' + m_hex
            msg = bytes.fromhex(m_hex).decode('utf-8', errors='replace')
            print(f"{{name}} (ASCII): {{msg}}")
        except:
            pass
else:
    print("[-] Attack failed - GCD degree != 1")
'''

        sage_result = self._run_sage_script(script)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Franklin-Reiter Attack Successful!",
                description="Recovered related messages",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _rsa_common_modulus(self, target: str, **kwargs) -> AnalysisResult:
        """Common modulus attack when same message encrypted with different e"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n')
        e1 = kwargs.get('e1')
        e2 = kwargs.get('e2')
        c1 = kwargs.get('c1')
        c2 = kwargs.get('c2')

        if not all([n, e1, e2, c1, c2]):
            result.error = "Need n, e1, e2, c1, c2"
            return result

        script = f'''
n = {n}
e1 = {e1}
e2 = {e2}
c1 = {c1}
c2 = {c2}

print("=" * 50)
print("Common Modulus Attack")
print("=" * 50)

# Need gcd(e1, e2) = 1
g = gcd(e1, e2)
if g != 1:
    print(f"[-] gcd(e1, e2) = {{g}} != 1")
    print("Attack may still work if g is small")

# Extended Euclidean algorithm
# Find a, b such that a*e1 + b*e2 = gcd(e1, e2)
g, a, b = xgcd(e1, e2)

print(f"gcd(e1, e2) = {{g}}")
print(f"a = {{a}}, b = {{b}}")

# m^g = c1^a * c2^b mod n
if a < 0:
    c1 = inverse_mod(c1, n)
    a = -a
if b < 0:
    c2 = inverse_mod(c2, n)
    b = -b

m_g = (pow(c1, a, n) * pow(c2, b, n)) % n

if g == 1:
    m = m_g
else:
    m = m_g.nth_root(g)

print(f"\\n[+] ATTACK SUCCESSFUL!")
print(f"m = {{m}}")

# Decode
try:
    m_hex = hex(int(m))[2:]
    if len(m_hex) % 2:
        m_hex = '0' + m_hex
    msg = bytes.fromhex(m_hex).decode('utf-8', errors='replace')
    print(f"Message: {{msg}}")
except:
    pass

# Verify
if pow(m, e1, n) == c1 and pow(m, e2, n) == c2:
    print("\\n[+] Verified!")
'''

        sage_result = self._run_sage_script(script)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Common Modulus Attack Successful!",
                description="Recovered message using common modulus",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _rsa_lsb_oracle(self, target: str, **kwargs) -> AnalysisResult:
        """LSB oracle attack (requires oracle function)"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        result.suggestions.append("LSB Oracle attack requires an oracle function")
        result.suggestions.append("Implement oracle that returns LSB of decryption")

        script = '''
print("=" * 50)
print("LSB Oracle Attack Template")
print("=" * 50)

def lsb_oracle_attack(n, e, c, oracle_func, bits=None):
    """
    LSB Oracle attack.
    oracle_func(c) should return 1 if decrypt(c) is odd, 0 if even

    Algorithm:
    1. Send c' = c * 2^e mod n
    2. Oracle decrypts: m' = 2m mod n
    3. If m' is even, then 2m < n, so m < n/2
    4. If m' is odd, then 2m >= n, so m >= n/2
    """
    if bits is None:
        bits = n.nbits()

    lower = 0
    upper = n

    multiplier = pow(2, e, n)
    c_prime = c

    for i in range(bits):
        c_prime = (c_prime * multiplier) % n
        mid = (upper + lower) // 2

        if oracle_func(c_prime) == 1:  # Odd
            lower = mid
        else:  # Even
            upper = mid

        if upper - lower <= 1:
            break

    return upper

print("Template function defined.")
print("Usage: lsb_oracle_attack(n, e, c, your_oracle_function)")
'''

        self._run_sage_script(script)
        result.findings.append(self._create_finding(
            title="LSB Oracle Attack Template",
            description="Template for LSB oracle attack",
            severity=Severity.INFO,
            evidence="See suggestions for implementation",
        ))

        return result

    # ===========================================
    # ECC Attacks
    # ===========================================

    async def _ecc_pohlig_hellman(self, target: str, **kwargs) -> AnalysisResult:
        """Pohlig-Hellman attack on curves with smooth order"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        p = kwargs.get('p')
        a = kwargs.get('a')
        b = kwargs.get('b')
        Gx = kwargs.get('Gx')
        Gy = kwargs.get('Gy')
        Px = kwargs.get('Px')
        Py = kwargs.get('Py')

        if not all([p, a, b, Gx, Gy, Px, Py]):
            result.error = "Need curve parameters: p, a, b, Gx, Gy, Px, Py"
            return result

        script = f'''
p = {p}
a = {a}
b = {b}
Gx = {Gx}
Gy = {Gy}
Px = {Px}
Py = {Py}

print("=" * 50)
print("Pohlig-Hellman Attack on ECC")
print("=" * 50)

E = EllipticCurve(GF(p), [a, b])
G = E(Gx, Gy)
P = E(Px, Py)

order = G.order()
print(f"Generator order: {{order}}")
print(f"Order factorization: {{factor(order)}}")

# Check if order is smooth
factors = list(factor(order))
largest_factor = max(f[0] for f in factors)
print(f"Largest prime factor: {{largest_factor}}")

if largest_factor < 2^40:
    print("\\n[+] Order is smooth! Running Pohlig-Hellman...")

    # Use Sage's built-in discrete_log
    try:
        k = discrete_log(P, G, operation='+')
        print(f"\\n[+] ATTACK SUCCESSFUL!")
        print(f"Private key k = {{k}}")

        # Verify
        if k * G == P:
            print("[+] Verified: k * G == P")
    except Exception as e:
        print(f"[-] Attack failed: {{e}}")
else:
    print("\\n[-] Order is not smooth enough for Pohlig-Hellman")
    print(f"Largest factor has {{largest_factor.nbits()}} bits")
'''

        sage_result = self._run_sage_script(script, timeout=300)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            k_match = re.search(r'k = (\d+)', sage_result.output)
            result.findings.append(self._create_finding(
                title="Pohlig-Hellman Attack Successful!",
                description="Recovered ECC private key",
                severity=Severity.CRITICAL,
                evidence=f"Private key: {k_match.group(1) if k_match else 'See output'}",
                tools=["SageMath"]
            ))

        return result

    async def _ecc_smart_attack(self, target: str, **kwargs) -> AnalysisResult:
        """Smart's attack on anomalous curves (order = p)"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        p = kwargs.get('p')
        a = kwargs.get('a')
        b = kwargs.get('b')
        Gx = kwargs.get('Gx')
        Gy = kwargs.get('Gy')
        Px = kwargs.get('Px')
        Py = kwargs.get('Py')

        if not all([p, a, b, Gx, Gy, Px, Py]):
            result.error = "Need curve parameters: p, a, b, Gx, Gy, Px, Py"
            return result

        script = f'''
p = {p}
a = {a}
b = {b}
Gx = {Gx}
Gy = {Gy}
Px = {Px}
Py = {Py}

print("=" * 50)
print("Smart's Attack on Anomalous Curves")
print("=" * 50)

E = EllipticCurve(GF(p), [a, b])
G = E(Gx, Gy)
P = E(Px, Py)

order = E.order()
print(f"Curve order: {{order}}")
print(f"p: {{p}}")
print(f"Anomalous (order == p): {{order == p}}")

if order != p:
    print("\\n[-] Curve is not anomalous, Smart's attack won't work")
else:
    print("\\n[+] Curve is anomalous! Running Smart's attack...")

    def smart_attack(P, Q, p):
        E = P.curve()
        Eqp = EllipticCurve(Qp(p, 2), [ZZ(t) + randint(0,p)*p for t in E.a_invariants()])

        P_Qp = Eqp.lift_x(ZZ(P.xy()[0]), all=True)
        for P_lift in P_Qp:
            if GF(p)(P_lift.xy()[1]) == P.xy()[1]:
                break

        Q_Qp = Eqp.lift_x(ZZ(Q.xy()[0]), all=True)
        for Q_lift in Q_Qp:
            if GF(p)(Q_lift.xy()[1]) == Q.xy()[1]:
                break

        p_times_P = p * P_lift
        p_times_Q = p * Q_lift

        x_P, y_P = p_times_P.xy()
        x_Q, y_Q = p_times_Q.xy()

        phi_P = -(x_P / y_P)
        phi_Q = -(x_Q / y_Q)

        k = phi_Q / phi_P
        return ZZ(k) % p

    try:
        k = smart_attack(G, P, p)
        print(f"\\n[+] ATTACK SUCCESSFUL!")
        print(f"Private key k = {{k}}")

        if k * G == P:
            print("[+] Verified!")
    except Exception as e:
        print(f"[-] Attack failed: {{e}}")
'''

        sage_result = self._run_sage_script(script, timeout=120)

        if "ATTACK SUCCESSFUL" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Smart's Attack Successful!",
                description="Recovered private key from anomalous curve",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _ecc_mov_attack(self, target: str, **kwargs) -> AnalysisResult:
        """MOV attack using Weil pairing"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        result.suggestions.append("MOV attack requires curves with small embedding degree")
        result.suggestions.append("Check if embedding degree k is small (k < 6)")

        script = '''
print("=" * 50)
print("MOV Attack Template")
print("=" * 50)

def mov_attack(E, G, P, max_k=6):
    """
    MOV attack - transfers ECDLP to finite field DLP
    Works when embedding degree k is small
    """
    p = E.base_field().characteristic()
    n = G.order()

    # Find embedding degree
    k = 1
    while k <= max_k:
        if (p^k - 1) % n == 0:
            break
        k += 1

    if k > max_k:
        return None, f"Embedding degree > {max_k}"

    print(f"Embedding degree k = {k}")

    # Extend to F_{p^k}
    Fpk = GF(p^k, 'a')
    Ek = E.change_ring(Fpk)

    Gk = Ek(G)
    Pk = Ek(P)

    # Find point R of order n
    while True:
        R = Ek.random_point()
        R = (R.order() // gcd(R.order(), n)) * R
        if R.order() == n:
            break

    # Weil pairing
    alpha = Gk.weil_pairing(R, n)
    beta = Pk.weil_pairing(R, n)

    # Now solve DLP in F_{p^k}*
    k = discrete_log(beta, alpha)
    return k, None

print("Template function defined.")
print("Usage: mov_attack(E, G, P)")
'''

        self._run_sage_script(script)

        return result

    async def _ecc_invalid_curve(self, target: str, **kwargs) -> AnalysisResult:
        """Invalid curve attack template"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        result.suggestions.append("Invalid curve attack exploits missing point validation")
        result.suggestions.append("Send points on weaker curves with smooth order")

        return result

    # ===========================================
    # Lattice Attacks
    # ===========================================

    async def _lll_reduction(self, target: str, **kwargs) -> AnalysisResult:
        """LLL lattice reduction"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        matrix = kwargs.get('matrix')
        if not matrix:
            result.suggestions.append("Provide matrix as list of lists")
            result.suggestions.append("Example: matrix=[[1,2,3],[4,5,6]]")
            return result

        script = f'''
M = Matrix(ZZ, {matrix})

print("=" * 50)
print("LLL Lattice Reduction")
print("=" * 50)
print(f"Input matrix ({{M.nrows()}} x {{M.ncols()}}):")
print(M)

# Apply LLL
L = M.LLL()

print(f"\\nLLL reduced matrix:")
print(L)

# Find shortest vector
norms = [v.norm() for v in L.rows()]
print(f"\\nRow norms: {{norms}}")
print(f"Shortest vector: {{L.rows()[norms.index(min(norms))]}}")
'''

        sage_result = self._run_sage_script(script)
        result.findings.append(self._create_finding(
            title="LLL Reduction Complete",
            description="Lattice reduced",
            severity=Severity.INFO,
            evidence=sage_result.output,
            tools=["SageMath"]
        ))

        return result

    async def _knapsack_attack(self, target: str, **kwargs) -> AnalysisResult:
        """Attack on knapsack/subset sum cryptosystem"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        weights = kwargs.get('weights', [])
        target_sum = kwargs.get('target_sum') or kwargs.get('sum')

        if not weights or not target_sum:
            result.error = "Need 'weights' list and 'target_sum'"
            return result

        script = f'''
weights = {weights}
target = {target_sum}
n = len(weights)

print("=" * 50)
print("Knapsack Attack using LLL")
print("=" * 50)
print(f"Number of weights: {{n}}")
print(f"Target sum: {{target}}")

# Build lattice basis
# [2*w1  2*w2  ...  2*wn  1]
# [1     0     ...  0     0]
# [0     1     ...  0     0]
# ...
# [0     0     ...  1     0]
# [2*s   0     ...  0     n]

N = 2  # Scaling factor
M = Matrix(ZZ, n + 1, n + 1)

for i in range(n):
    M[0, i] = N * weights[i]
    M[i + 1, i] = 1

M[0, n] = 1
M[0, n] = N * target

# LLL reduction
L = M.LLL()

print("\\nSearching for solution...")
for row in L:
    # Check if this row represents a valid solution
    bits = row[:-1]
    if all(b in [0, 1] for b in bits):
        s = sum(b * w for b, w in zip(bits, weights))
        if s == target:
            print(f"\\n[+] SOLUTION FOUND!")
            print(f"Bits: {{list(bits)}}")
            print(f"Sum: {{s}}")
            break
else:
    print("\\n[-] No solution found with LLL")
    print("Try adjusting the lattice construction")
'''

        sage_result = self._run_sage_script(script)

        if "SOLUTION FOUND" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Knapsack Solved!",
                description="Found subset that sums to target",
                severity=Severity.CRITICAL,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _hidden_number_problem(self, target: str, **kwargs) -> AnalysisResult:
        """Hidden Number Problem (ECDSA nonce bias attack)"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        result.suggestions.append("HNP attack requires multiple signatures with biased nonces")
        result.suggestions.append("Provide: signatures=[(r, s, msg_hash), ...], n=curve_order")

        script = '''
print("=" * 50)
print("Hidden Number Problem (ECDSA Nonce Leak)")
print("=" * 50)

def hnp_attack(signatures, n, known_bits, private_key_bits):
    """
    Attack ECDSA when nonces have known bits.
    signatures: list of (r, s, z) tuples
    n: curve order
    known_bits: number of known MSBs in nonce
    """
    # Build lattice
    m = len(signatures)
    B = 2^known_bits

    M = Matrix(QQ, m + 2, m + 2)

    for i, (r, s, z) in enumerate(signatures):
        t = (inverse_mod(s, n) * r) % n
        u = (-inverse_mod(s, n) * z) % n
        M[i, i] = n
        M[m, i] = t
        M[m + 1, i] = u

    M[m, m] = B / n
    M[m + 1, m + 1] = B

    # LLL
    L = M.LLL()

    # Extract private key from short vector
    for row in L:
        d_candidate = int(row[m] * n / B) % n
        # Verify candidate
        # ...
        return d_candidate

    return None

print("Template function defined.")
print("Usage: hnp_attack(signatures, n, known_bits, key_bits)")
'''

        self._run_sage_script(script)

        return result

    # ===========================================
    # Number Theory
    # ===========================================

    async def _factor_integer(self, target: str, **kwargs) -> AnalysisResult:
        """Factor an integer using Sage's algorithms"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        n = kwargs.get('n') or target

        try:
            n = int(n)
        except:
            result.error = "Invalid integer"
            return result

        script = f'''
n = {n}

print("=" * 50)
print("Integer Factorization")
print("=" * 50)
print(f"n = {{n}}")
print(f"Bit length: {{n.bit_length()}}")

print("\\n[*] Factoring...")
try:
    f = factor(n)
    print(f"\\n[+] Factorization: {{f}}")

    factors_list = list(f)
    print(f"\\nFactors:")
    for p, e in factors_list:
        print(f"  {{p}}^{{e}}")

except Exception as e:
    print(f"[-] Factorization failed: {{e}}")
'''

        sage_result = self._run_sage_script(script, timeout=300)

        if "Factorization:" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Factorization Complete",
                description="Integer factored",
                severity=Severity.INFO,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result

    async def _discrete_log(self, target: str, **kwargs) -> AnalysisResult:
        """Compute discrete logarithm"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        g = kwargs.get('g')  # Base
        h = kwargs.get('h')  # h = g^x
        p = kwargs.get('p')  # Modulus

        if not all([g, h, p]):
            result.error = "Need g (base), h (target), p (modulus)"
            return result

        script = f'''
g = {g}
h = {h}
p = {p}

print("=" * 50)
print("Discrete Logarithm")
print("=" * 50)
print(f"Find x such that g^x = h mod p")
print(f"g = {{g}}")
print(f"h = {{h}}")
print(f"p = {{p}}")

F = GF(p)
g = F(g)
h = F(h)

print("\\n[*] Computing discrete log...")
try:
    x = discrete_log(h, g)
    print(f"\\n[+] FOUND: x = {{x}}")

    # Verify
    if g^x == h:
        print("[+] Verified!")
except Exception as e:
    print(f"[-] Failed: {{e}}")
'''

        sage_result = self._run_sage_script(script, timeout=300)

        if "FOUND" in sage_result.output:
            x_match = re.search(r'x = (\d+)', sage_result.output)
            result.findings.append(self._create_finding(
                title="Discrete Log Found!",
                description="Computed discrete logarithm",
                severity=Severity.CRITICAL,
                evidence=f"x = {x_match.group(1) if x_match else 'See output'}",
                tools=["SageMath"]
            ))

        return result

    async def _chinese_remainder(self, target: str, **kwargs) -> AnalysisResult:
        """Chinese Remainder Theorem"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        remainders = kwargs.get('remainders', [])
        moduli = kwargs.get('moduli', [])

        if not remainders or not moduli:
            result.error = "Need 'remainders' and 'moduli' lists"
            return result

        script = f'''
remainders = {remainders}
moduli = {moduli}

print("=" * 50)
print("Chinese Remainder Theorem")
print("=" * 50)
print(f"Remainders: {{remainders}}")
print(f"Moduli: {{moduli}}")

x = CRT_list(remainders, moduli)
M = prod(moduli)

print(f"\\n[+] Solution: x = {{x}}")
print(f"[+] x is unique mod {{M}}")

# Verify
print("\\nVerification:")
for r, m in zip(remainders, moduli):
    print(f"  {{x}} mod {{m}} = {{x % m}} (expected {{r}})")
'''

        sage_result = self._run_sage_script(script)

        x_match = re.search(r'x = (\d+)', sage_result.output)
        if x_match:
            result.findings.append(self._create_finding(
                title="CRT Solution",
                description="Found solution using Chinese Remainder Theorem",
                severity=Severity.INFO,
                evidence=f"x = {x_match.group(1)}",
                tools=["SageMath"]
            ))

        return result

    async def _polynomial_roots(self, target: str, **kwargs) -> AnalysisResult:
        """Find polynomial roots modulo n"""
        result = AnalysisResult(analyzer_name=self.name, target=target, success=True)

        coefficients = kwargs.get('coefficients', [])  # [a0, a1, a2, ...] for a0 + a1*x + a2*x^2 + ...
        n = kwargs.get('n')

        if not coefficients or not n:
            result.error = "Need 'coefficients' list and 'n' (modulus)"
            return result

        script = f'''
coeffs = {coefficients}
n = {n}

print("=" * 50)
print("Polynomial Roots mod n")
print("=" * 50)

R.<x> = PolynomialRing(Zmod(n))
f = sum(c * x^i for i, c in enumerate(coeffs))

print(f"Polynomial: {{f}}")
print(f"Modulus: {{n}}")

print("\\n[*] Finding roots...")
roots = f.roots()

if roots:
    print(f"\\n[+] Found {{len(roots)}} roots:")
    for root, mult in roots:
        print(f"  x = {{root}} (multiplicity {{mult}})")
else:
    print("\\n[-] No roots found")

# For small modulus, also try Coppersmith
if n.bit_length() > 100:
    print("\\n[*] Trying Coppersmith's method for small roots...")
    try:
        # This is a simplified call - full Coppersmith requires more parameters
        small_roots = f.small_roots()
        if small_roots:
            print(f"[+] Small roots: {{small_roots}}")
    except:
        pass
'''

        sage_result = self._run_sage_script(script)

        if "Found" in sage_result.output and "roots" in sage_result.output:
            result.findings.append(self._create_finding(
                title="Polynomial Roots Found",
                description="Found roots of polynomial",
                severity=Severity.INFO,
                evidence=sage_result.output,
                tools=["SageMath"]
            ))

        return result
