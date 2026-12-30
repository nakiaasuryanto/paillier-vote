"""Implementasi native Paillier cryptosystem."""

import secrets

# Basis kecil untuk pre-filter pembangkitan prima (mempercepat Miller-Rabin)
_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61,
    67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137,
    139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
]


# =====================================================================
# BAB 2.2 — ALAT BILANGAN BULAT (gcd, lcm, extended Euclidean, invers)
# =====================================================================

def gcd(a: int, b: int) -> int:
    """Algoritma Euclidean untuk GCD."""
    while b != 0:
        a, b = b, a % b
    return a


def lcm(a: int, b: int) -> int:
    """LCM via identitas lcm(a,b) = a*b / gcd(a,b)."""
    return a * b // gcd(a, b)


def extended_gcd(a: int, b: int) -> tuple:
    """Extended Euclidean: return (g, x, y) dimana a*x + b*y = g."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """Invers multiplikatif modular a^-1 mod m."""
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"invers modular tidak ada: gcd({a}, {m}) = {g} != 1")
    return x % m


# =====================================================================
# BAB 2.2.1 / 3.a.i — PEMBANGKITAN BILANGAN PRIMA BESAR (Miller-Rabin)
# =====================================================================

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Uji primalitas Miller-Rabin dengan `rounds` iterasi."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Tulis n - 1 = 2^k * q dengan q ganjil
    d = n - 1
    k = 0
    while d % 2 == 0:
        d //= 2
        k += 1

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)  # basis acak a ∈ [2, n-2]
        x = pow(a, d, n)                  # x = a^q mod n
        if x == 1 or x == n - 1:
            continue
        for _ in range(k - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # a adalah witness bahwa n komposit
    return True


def generate_prime(bits: int) -> int:
    """Bangkitkan bilangan prima acak sepanjang `bits` bit."""
    if bits < 8:
        raise ValueError("ukuran prima minimal 8 bit untuk keperluan testing")
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if any(candidate % p == 0 for p in _SMALL_PRIMES if p != candidate):
            continue
        if is_probable_prime(candidate):
            return candidate


# =====================================================================
# (2.5)-(2.6) — FUNGSI L DAN KUNCI PAILLIER
# =====================================================================

def L(u: int, n: int) -> int:
    """Fungsi L(u) = (u - 1) / n."""
    return (u - 1) // n


class PublicKey:
    """Kunci publik Paillier (n, g) — Persamaan (2.5)."""

    def __init__(self, n: int, g: int):
        self.n = n
        self.g = g
        self.n2 = n * n

    def encrypt(self, m: int, r: int = None) -> int:
        """Enkripsi: C = g^m * r^n mod n². r acak jika None."""
        if not 0 <= m < self.n:
            raise ValueError(f"plaintext m={m} harus di [0, n)")

        if r is None:
            # r ∈ Z*_n, yaitu gcd(r, n) = 1
            while True:
                r = 1 + secrets.randbelow(self.n - 1)  # r ∈ [1, n-1]
                if gcd(r, self.n) == 1:
                    break
        elif not 1 <= r < self.n or gcd(r, self.n) != 1:
            raise ValueError("r harus anggota Z*_n (gcd(r, n) = 1)")

        # C = g^m * r^n mod n²   ← persamaan (2.5), literal
        return pow(self.g, m, self.n2) * pow(r, self.n, self.n2) % self.n2

    def add(self, c1: int, c2: int) -> int:
        """Penjumlahan homomorfik: E(m1) * E(m2) mod n² = E(m1 + m2)."""
        return c1 * c2 % self.n2


class PrivateKey:
    """Kunci privat Paillier (λ, μ) — Persamaan (2.6)."""

    def __init__(self, pub: PublicKey, lam: int, mu: int, p: int = None, q: int = None):
        self.public_key = pub
        self.lam = lam   # λ = lcm(p-1, q-1)
        self.mu = mu     # μ = (L(g^λ mod n²))^-1 mod n
        self.p = p
        self.q = q

    def decrypt(self, c: int) -> int:
        """Dekripsi: m = L(C^λ mod n²) * μ mod n."""
        if not 0 <= c < self.public_key.n2:
            raise ValueError("ciphertext harus di [0, n²)")
        return L(pow(c, self.lam, self.public_key.n2), self.public_key.n) * self.mu % self.public_key.n


# =====================================================================
# (2.1)-(2.4) — PEMBANGKITAN KUNCI (metodologi 3.a.i-vii)
# =====================================================================

def derive_keypair(p: int, q: int, g: int) -> tuple:
    """Turunkan keypair dari prima p, q dan basis g."""
    n = p * q                                            # (2.1)
    n2 = n * n
    lam = lcm(p - 1, q - 1)                              # (2.2)

    # g harus anggota Z*_n², yaitu gcd(g, n²) = 1  (setara gcd(g, n) = 1)
    if gcd(g, n) != 1:
        raise ValueError("g harus anggota Z*_n² (gcd(g, n) = 1)")

    # (2.3): syarat gcd(L(g^λ mod n²), n) = 1
    gl = L(pow(g, lam, n2), n)
    if gcd(gl, n) != 1:
        raise ValueError(
            "g tidak memenuhi syarat gcd(L(g^λ mod n²), n) = 1 — pilih g lain"
        )

    # (2.4): μ = (L(g^λ mod n²))^-1 mod n
    mu = mod_inverse(gl, n)

    pub = PublicKey(n, g)
    priv = PrivateKey(pub, lam, mu, p=p, q=q)
    return pub, priv


def generate_keypair(key_size: int = 2048) -> tuple:
    """Generate keypair Paillier dengan modulus `key_size` bit."""
    if key_size < 32:
        raise ValueError("key_size minimal 32 bit (testing)")
    half = key_size // 2

    # 3.a.i — p, q prima acak dengan gcd(pq, (p-1)(q-1)) = 1
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        # gcd(pq, (p-1)(q-1)) = 1  ⟺  gcd(p, q-1) = 1 dan gcd(q, p-1) = 1
        if gcd(p, q - 1) == 1 and gcd(q, p - 1) == 1:
            break

    # 3.a.iv — g = 1 + n (Teorema 2.30 skripsi; syarat (2.3) otomatis terpenuhi)
    g = 1 + p * q

    pub, priv = derive_keypair(p, q, g)                 # (2.4), (2.6)
    return pub, priv


# =====================================================================
# (2.8)-(2.9) — TALLY HOMOMORPHIC PER-KOLOM KANDIDAT
# =====================================================================

def tally(ciphertexts: list, pub: PublicKey) -> int:
    """Tally homomorfik: Π C_i mod n² = E(Σ m_i)."""
    acc = 1
    for c in ciphertexts:
        acc = pub.add(acc, c)  # acc = acc * c mod n²
    return acc


def decrypt_tally_value(c: int, priv: PrivateKey) -> int:
    """Dekripsi hasil tally: D(Π C_i) = Σ m_i."""
    return priv.decrypt(c)
