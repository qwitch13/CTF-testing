"""
Distributed CTF Cracker - Task Implementations
Actual cryptographic operations that run on worker nodes.
"""

import math
import random
import hashlib
from typing import Dict, Any, Optional, Tuple, List
from functools import lru_cache

# Try to import gmpy2 for faster math, fall back to pure Python
try:
    import gmpy2
    from gmpy2 import mpz, isqrt, gcd, powmod, is_prime, next_prime, invert
    HAS_GMPY2 = True
except ImportError:
    HAS_GMPY2 = False

    def mpz(x):
        return int(x)

    def isqrt(n):
        if n < 0:
            raise ValueError("Square root of negative number")
        if n == 0:
            return 0
        x = n
        y = (x + 1) // 2
        while y < x:
            x = y
            y = (x + n // x) // 2
        return x

    def gcd(a, b):
        while b:
            a, b = b, a % b
        return a

    def powmod(base, exp, mod):
        return pow(base, exp, mod)

    def is_prime(n):
        if n < 2:
            return False
        if n == 2:
            return True
        if n % 2 == 0:
            return False
        for i in range(3, isqrt(n) + 1, 2):
            if n % i == 0:
                return False
        return True

    def next_prime(n):
        if n < 2:
            return 2
        n = n + 1 if n % 2 == 0 else n + 2
        while not is_prime(n):
            n += 2
        return n

    def invert(a, m):
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y

        _, x, _ = extended_gcd(a % m, m)
        return (x % m + m) % m


# ===========================================
# RSA Factorization Methods
# ===========================================

def trial_division_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Trial division factorization for a range of potential factors.

    Params:
        n: Number to factor
        range_start: Start of factor range to check
        range_end: End of factor range to check
    """
    n = mpz(params["n"])
    start = mpz(params["range_start"])
    end = mpz(params["range_end"])

    # Ensure we only check odd numbers (except 2)
    if start == 2:
        if n % 2 == 0:
            return {"found": True, "factor": 2, "cofactor": int(n // 2)}
        start = 3
    elif start % 2 == 0:
        start += 1

    # Trial division
    for i in range(int(start), int(end), 2):
        if n % i == 0:
            return {
                "found": True,
                "factor": i,
                "cofactor": int(n // i),
            }

    return {"found": False, "checked_range": [int(start), int(end)]}


def pollard_rho_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Pollard's Rho algorithm for factorization.

    Params:
        n: Number to factor
        seed: Starting seed for the sequence
        max_iterations: Maximum iterations before giving up
    """
    n = mpz(params["n"])
    seed = params.get("seed", 2)
    max_iter = params.get("max_iterations", 10**7)

    def f(x, c, n):
        return (x * x + c) % n

    x = mpz(seed)
    y = mpz(seed)
    c = mpz(seed + 1)
    d = mpz(1)

    # Brent's improvement
    r = 1
    q = 1
    g = 1

    while g == 1:
        y = x
        for _ in range(r):
            x = f(x, c, n)

        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(128, r - k)):
                y = f(y, c, n)
                q = (q * abs(x - y)) % n

            g = gcd(q, n)
            k += 128

        r *= 2

        if r > max_iter:
            break

    if g == n:
        # Backtrack
        while True:
            ys = f(ys, c, n)
            g = gcd(abs(x - ys), n)
            if g > 1:
                break

    if 1 < g < n:
        return {
            "found": True,
            "factor": int(g),
            "cofactor": int(n // g),
        }

    return {"found": False, "seed": seed, "iterations": r}


def pollard_pm1_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Pollard's p-1 algorithm.

    Params:
        n: Number to factor
        B1: Smoothness bound for stage 1
        B2: Smoothness bound for stage 2 (optional)
    """
    n = mpz(params["n"])
    B1 = params.get("B1", 10**6)
    B2 = params.get("B2", 10**7)

    # Stage 1
    a = mpz(2)

    # Generate primes up to B1
    prime = 2
    while prime <= B1:
        # Find largest power of prime <= B1
        pp = prime
        while pp * prime <= B1:
            pp *= prime
        a = powmod(a, int(pp), n)
        prime = int(next_prime(prime))

    g = gcd(a - 1, n)

    if 1 < g < n:
        return {
            "found": True,
            "factor": int(g),
            "cofactor": int(n // g),
            "stage": 1,
        }

    # Stage 2 (optional, if B2 > B1)
    if B2 > B1:
        # Simple stage 2: check individual primes
        prime = int(next_prime(B1))
        while prime <= B2:
            a = powmod(a, prime, n)
            g = gcd(a - 1, n)
            if 1 < g < n:
                return {
                    "found": True,
                    "factor": int(g),
                    "cofactor": int(n // g),
                    "stage": 2,
                }
            prime = int(next_prime(prime))

    return {"found": False, "B1": B1, "B2": B2}


def ecm_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Elliptic Curve Method (ECM) factorization.
    Simplified implementation.

    Params:
        n: Number to factor
        curve_start: Starting curve index
        curve_end: Ending curve index
        B1: Smoothness bound
    """
    n = mpz(params["n"])
    curve_start = params.get("curve_start", 0)
    curve_end = params.get("curve_end", 10)
    B1 = params.get("B1", 10000)

    def ec_add(P, Q, n, a):
        """Add two points on elliptic curve y^2 = x^3 + ax + b mod n"""
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2:
            if (y1 + y2) % n == 0:
                return None
            # Point doubling
            try:
                inv = int(invert(2 * y1, n))
            except:
                g = gcd(2 * y1, n)
                if 1 < g < n:
                    raise FactorFound(int(g))
                return None
            lam = ((3 * x1 * x1 + a) * inv) % n
        else:
            try:
                inv = int(invert(x2 - x1, n))
            except:
                g = gcd(x2 - x1, n)
                if 1 < g < n:
                    raise FactorFound(int(g))
                return None
            lam = ((y2 - y1) * inv) % n

        x3 = (lam * lam - x1 - x2) % n
        y3 = (lam * (x1 - x3) - y1) % n
        return (x3, y3)

    def ec_mul(k, P, n, a):
        """Scalar multiplication on elliptic curve"""
        R = None
        Q = P
        while k > 0:
            if k & 1:
                R = ec_add(R, Q, n, a)
            Q = ec_add(Q, Q, n, a)
            k >>= 1
        return R

    class FactorFound(Exception):
        def __init__(self, factor):
            self.factor = factor

    # Try different curves
    for curve_idx in range(curve_start, curve_end):
        # Generate curve parameters
        random.seed(curve_idx * 12345)
        sigma = random.randint(6, 10**9)

        # Montgomery curve parametrization
        u = (sigma * sigma - 5) % n
        v = (4 * sigma) % n

        try:
            v_inv = int(invert(v, n))
        except:
            g = gcd(v, n)
            if 1 < g < n:
                return {"found": True, "factor": int(g), "cofactor": int(n // g)}
            continue

        x = (u * u * u * v_inv) % n
        a = ((v - u) ** 3 * (3 * u + v) * int(invert(4 * u ** 3 * v, n)) - 2) % n

        P = (x, 1)  # Simplified, actual implementation needs proper y

        try:
            # Stage 1: multiply by product of prime powers
            prime = 2
            while prime <= B1:
                pp = prime
                while pp * prime <= B1:
                    pp *= prime
                P = ec_mul(int(pp), P, n, a)
                if P is None:
                    break
                prime = int(next_prime(prime))

        except FactorFound as e:
            return {
                "found": True,
                "factor": e.factor,
                "cofactor": int(n // e.factor),
                "curve": curve_idx,
            }

    return {"found": False, "curves_tried": curve_end - curve_start}


def quadratic_sieve_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Quadratic Sieve factorization - relation collection phase.
    This is a simplified implementation for demonstration.

    Params:
        n: Number to factor
        sieve_start: Start of sieving interval
        sieve_size: Size of sieving interval
        factor_base_size: Number of primes in factor base
    """
    n = mpz(params["n"])
    sieve_start = params.get("sieve_start", 0)
    sieve_size = params.get("sieve_size", 10**6)
    fb_size = params.get("factor_base_size", 100)

    sqrt_n = isqrt(n)

    # Build factor base (small primes where n is a quadratic residue)
    factor_base = [-1]  # Include -1 for negative values
    prime = 2
    while len(factor_base) < fb_size:
        if prime == 2 or powmod(n, (prime - 1) // 2, prime) == 1:
            factor_base.append(int(prime))
        prime = int(next_prime(prime))

    # Sieve for smooth numbers
    smooth_relations = []

    for offset in range(sieve_start, sieve_start + sieve_size):
        x = sqrt_n + offset
        y = x * x - n

        if y == 0:
            continue

        # Try to factor y over factor base
        y_factors = {}
        remaining = abs(int(y))

        if y < 0:
            y_factors[-1] = 1
            remaining = -remaining

        for p in factor_base[1:]:
            exp = 0
            while remaining % p == 0:
                remaining //= p
                exp += 1
            if exp > 0:
                y_factors[p] = exp

        # If fully factored, we found a smooth relation
        if remaining == 1:
            smooth_relations.append({
                "x": int(x),
                "y_factors": y_factors,
            })

            # If we have enough relations, we could try matrix reduction
            if len(smooth_relations) >= fb_size + 10:
                break

    return {
        "found": False,
        "relations": smooth_relations,
        "relation_count": len(smooth_relations),
        "sieve_start": sieve_start,
        "sieve_end": sieve_start + sieve_size,
    }


# ===========================================
# Hash Cracking
# ===========================================

def hash_crack_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Hash cracking via brute force or wordlist.

    Params:
        hash_value: Hash to crack
        hash_type: Type of hash (md5, sha1, sha256, etc.)
        mode: 'bruteforce' or 'wordlist'
        charset: Characters to use (for bruteforce)
        min_length: Minimum password length
        max_length: Maximum password length
        range_start: Starting index for this chunk
        range_end: Ending index for this chunk
        wordlist_chunk: List of words to try (for wordlist mode)
    """
    hash_value = params["hash_value"].lower()
    hash_type = params.get("hash_type", "md5")
    mode = params.get("mode", "bruteforce")

    hash_func = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
    }.get(hash_type, hashlib.md5)

    if mode == "wordlist":
        # Wordlist mode
        words = params.get("wordlist_chunk", [])
        for word in words:
            if hash_func(word.encode()).hexdigest() == hash_value:
                return {"found": True, "password": word}
        return {"found": False, "tried": len(words)}

    else:
        # Bruteforce mode
        charset = params.get("charset", "abcdefghijklmnopqrstuvwxyz0123456789")
        min_len = params.get("min_length", 1)
        max_len = params.get("max_length", 8)
        range_start = params.get("range_start", 0)
        range_end = params.get("range_end", 10**6)

        def index_to_password(idx, charset, length):
            """Convert index to password of given length"""
            base = len(charset)
            chars = []
            for _ in range(length):
                chars.append(charset[idx % base])
                idx //= base
            return ''.join(reversed(chars))

        # Calculate which length and position this range covers
        base = len(charset)
        current_idx = 0

        for length in range(min_len, max_len + 1):
            length_count = base ** length
            if current_idx + length_count <= range_start:
                current_idx += length_count
                continue

            # Calculate starting position within this length
            start_in_length = max(0, range_start - current_idx)
            end_in_length = min(length_count, range_end - current_idx)

            for i in range(start_in_length, end_in_length):
                password = index_to_password(i, charset, length)
                if hash_func(password.encode()).hexdigest() == hash_value:
                    return {"found": True, "password": password}

            current_idx += length_count
            if current_idx >= range_end:
                break

        return {"found": False, "range": [range_start, range_end]}


# ===========================================
# Discrete Logarithm
# ===========================================

def discrete_log_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Baby-step Giant-step algorithm for discrete logarithm.

    Find x such that g^x = h (mod p)

    Params:
        g: Base
        h: Target
        p: Prime modulus
        range_start: Starting range for giant steps
        range_end: Ending range for giant steps
    """
    g = mpz(params["g"])
    h = mpz(params["h"])
    p = mpz(params["p"])
    range_start = params.get("range_start", 0)
    range_end = params.get("range_end", 10**6)

    m = isqrt(p) + 1

    # Baby step: compute g^j for j in [0, m)
    # (This could be pre-computed and shared)
    baby_steps = {}
    val = mpz(1)
    for j in range(int(m)):
        baby_steps[int(val)] = j
        val = (val * g) % p

    # Giant step: compute h * (g^(-m))^i for i in range
    g_inv_m = powmod(invert(g, p), m, p)

    gamma = (h * powmod(g_inv_m, range_start, p)) % p

    for i in range(range_start, min(range_end, int(m))):
        if int(gamma) in baby_steps:
            j = baby_steps[int(gamma)]
            x = i * int(m) + j

            # Verify
            if powmod(g, x, p) == h:
                return {"found": True, "x": int(x)}

        gamma = (gamma * g_inv_m) % p

    return {"found": False, "range": [range_start, range_end]}


# ===========================================
# Utility Functions
# ===========================================

def fermat_factor_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Fermat's factorization method.
    Works well when factors are close together.

    Params:
        n: Number to factor
        max_iterations: Maximum iterations
    """
    n = mpz(params["n"])
    max_iter = params.get("max_iterations", 10**6)

    a = isqrt(n)
    if a * a == n:
        return {"found": True, "factor": int(a), "cofactor": int(a)}

    a += 1

    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)

        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                return {
                    "found": True,
                    "factor": int(min(p, q)),
                    "cofactor": int(max(p, q)),
                }
        a += 1

    return {"found": False, "iterations": max_iter}


def williams_pp1_chunk(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Williams' p+1 algorithm.
    Complements Pollard p-1 for different types of primes.

    Params:
        n: Number to factor
        B: Smoothness bound
    """
    n = mpz(params["n"])
    B = params.get("B", 10**6)

    # Lucas sequence
    for A in range(3, 20):  # Try different starting values
        v = mpz(A)

        prime = 2
        while prime <= B:
            pp = prime
            while pp * prime <= B:
                pp *= prime

            # Lucas V_k computation
            v1 = v
            v2 = (v * v - 2) % n

            for bit in bin(int(pp))[3:]:
                if bit == '1':
                    v1 = (v1 * v2 - v) % n
                    v2 = (v2 * v2 - 2) % n
                else:
                    v2 = (v1 * v2 - v) % n
                    v1 = (v1 * v1 - 2) % n

            v = v1
            prime = int(next_prime(prime))

        g = gcd(v - 2, n)
        if 1 < g < n:
            return {
                "found": True,
                "factor": int(g),
                "cofactor": int(n // g),
                "A": A,
            }

    return {"found": False, "B": B}
