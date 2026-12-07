"""
Implementasi native Paillier cryptosystem — dibangun dari nol sesuai
formulasi pada skripsi (tanpa library kriptografi eksternal).

Setiap fungsi dipetakan langsung ke persamaan pada draft skripsi:

  Pembangkitan kunci (2.1)-(2.4) & metodologi 3.a.i-vii:
      n  = p * q                                    (2.1)
      λ  = lcm(p-1, q-1)                            (2.2)
      syarat g: gcd(L(g^λ mod n²), n) = 1           (2.3)
      μ  = (L(g^λ mod n²))^-1 mod n                 (2.4)

  Enkripsi (2.5) & metodologi 3.c.ii:
      C = g^m * r^n mod n²                          (2.5)

  Dekripsi (2.6):
      m = L(C^λ mod n²) * μ mod n                   (2.6)

  Homomorphic tally (2.8) & metodologi 3.d:
      Tally = Π C_i mod n² = E(Σ m_i)               (2.8)

  Hasil akhir (2.9) & metodologi 3.e:
      Hasil = D(Π C_i mod n²) = Σ m_i mod n         (2.9)

dengan fungsi L(u) = (u - 1) / n.

Referensi:
- Paillier, P. (1999). "Public-Key Cryptosystems Based on Composite Degree
  Residuosity Classes." EUROCRYPT '99.
- Trappe & Washington (2006) — bab aritmetika modular, gcd, algoritma
  Euclidean & extended Euclidean (Bab 2.2 skripsi).

Catatan: bilangan bulat besar Python (arbitrary precision) membuat seluruh
operasi aritmetika modular di atas dapat ditulis literal persis seperti
formulasi matematisnya.
"""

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
    """
    Greatest Common Divisor via algoritma Euclidean (Bab 2.2.2 skripsi).

    Membagi berulang kali dan mengambil sisa pembagian hingga sisa nol;
    sisa terakhir yang bukan nol adalah gcd.
    """
    while b != 0:
        a, b = b, a % b
    return a


def lcm(a: int, b: int) -> int:
    """
    Least Common Multiple, dipakai untuk λ = lcm(p-1, q-1) pada (2.2).

    Identitas: lcm(a, b) * gcd(a, b) = a * b
    """
    return a * b // gcd(a, b)


def extended_gcd(a: int, b: int) -> tuple:
    """
    Extended Euclidean algorithm (Bab 2.2.2 skripsi).

    Mengembalikan (g, x, y) sehingga:
        a*x + b*y = g = gcd(a, b)

    Koefisien x dipakai untuk menghitung invers modular.
    """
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
    """
    Invers multiplikatif modular a^-1 mod m via extended Euclidean.

    Dipakai untuk menghitung μ pada (2.4):
        μ = (L(g^λ mod n²))^-1 mod n

    Existensi invers terjamin jika dan hanya jika gcd(a, m) = 1 —
    itulah gunanya syarat gcd pada (2.3).
    """
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"invers modular tidak ada: gcd({a}, {m}) = {g} != 1")
    return x % m


# =====================================================================
# BAB 2.2.1 / 3.a.i — PEMBANGKITAN BILANGAN PRIMA BESAR (Miller-Rabin)
# =====================================================================

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """
    Uji primalitas probabilistik Miller-Rabin.

    Bilangan prima besar (ratusan digit) tidak bisa diuji dengan trial
    division; Miller-Rabin menguji n terhadap `rounds` basis acak.
    Satu basis "composite witness" cukup membuktikan n komposit;
    jika tidak ada witness yang lolos, n prima dengan probabilitas
    kesalahan < 4^(-rounds).
    """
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
    """
    Bangkitkan bilangan prima acak sepanjang `bits` bit.

    Metode (3.a.i — "dua bilangan prima besar p dan q dipilih acak"):
    1. Pilih kandidat ganjil acak `bits` bit (2 bit tertinggi di-set
       agar nilainya benar-benar dekat 2^bits).
    2. Saring dengan basis kecil (murah) sebelum Miller-Rabin (mahal).
    3. Uji Miller-Rabin; ulang sampai dapat prima.
    """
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
    """
    Fungsi L pada skripsi:
        L(u) = (u - 1) / n

    Terdefinisi untuk u ≡ 1 (mod n); hasilnya selalu bulat untuk
    elemen-elemen yang muncul di Paillier.
    """
    return (u - 1) // n


class PublicKey:
    """Kunci publik Paillier (n, g) — Persamaan (2.5)."""

    def __init__(self, n: int, g: int):
        self.n = n
        self.g = g
        self.n2 = n * n

    def encrypt(self, m: int, r: int = None) -> int:
        """
        Enkripsi (2.5):
            C = g^m * r^n mod n²

        r dipilih acak dari Z*_n secara SERAGAM dan BERBEDA untuk setiap
        enkripsi (metodologi 3.c.ii) — inilah yang membuat skema ini
        probabilistik: plaintext sama bisa menghasilkan ciphertext
        berbeda (Tabel 2.2 skripsi).

        Args:
            m: plaintext, 0 <= m < n
            r: (untuk testing) nilai r deterministik; default None = acak

        Returns:
            Ciphertext C sebagai integer.
        """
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
        """
        Penjumlahan homomorphic dua ciphertext (bentuk dua-suku dari (2.8)):
            E(m1) * E(m2) mod n² = E(m1 + m2 mod n)

        Perkalian ciphertext di Z_{n²} = penjumlahan plaintext di Z_n.
        """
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
        """
        Dekripsi (2.6):
            m = L(C^λ mod n²) * μ mod n

        Mengembalikan plaintext m dari ciphertext C.
        """
        if not 0 <= c < self.public_key.n2:
            raise ValueError("ciphertext harus di [0, n²)")
        # m = L(C^λ mod n²) * μ mod n   ← persamaan (2.6), literal
        return L(pow(c, self.lam, self.public_key.n2), self.public_key.n) * self.mu % self.public_key.n


# =====================================================================
# (2.1)-(2.4) — PEMBANGKITAN KUNCI (metodologi 3.a.i-vii)
# =====================================================================

def derive_keypair(p: int, q: int, g: int) -> tuple:
    """
    Turunkan pasangan kunci dari prima p, q dan basis g yang SUDAH dipilih.

    Langkah 3.a.ii-vii metodologi:
        ii.   n  = p * q                                (2.1)
        iii.  λ  = lcm(p-1, q-1)                        (2.2)
        iv.   g  ∈ Z*_n²  (dipilih pemanggil)
        v.    cek gcd(L(g^λ mod n²), n) = 1             (2.3)
        vi.   μ  = (L(g^λ mod n²))^-1 mod n             (2.4)
        vii.  Public key (n, g), private key (λ, μ)
    """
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
    """
    Pembangkitan kunci lengkap sesuai metodologi 3.a.i-vii dan subbab 2.4.1.

    3.a.i  Input: dua prima besar p, q acak & independen, dengan syarat
           gcd(pq, (p-1)(q-1)) = 1 (syarat input pada subbab 2.4.1).
    3.a.iv Tetapkan g = 1 + n sesuai Teorema 2.30 skripsi.

    Berdasarkan teorema binomial, (1+n)^x ≡ 1 + xn (mod n²), sehingga
    L(g^λ mod n²) = λ. Karena gcd(λ, n) = 1 dijamin oleh syarat input
    p dan q, syarat (2.3) otomatis terpenuhi tanpa perlu pengujian.

    Args:
        key_size: panjang modulus n dalam bit (p dan q masing-masing
                  key_size/2 bit). Default 2048.

    Returns:
        (PublicKey, PrivateKey)
    """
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
    """
    Penjumlahan homomorphic seluruh ciphertext satu kolom kandidat (2.8):

        Tally = Π_{i=1}^{T} C_i mod n² = E(Σ_{i=1}^{T} m_i)

    Elemen netral perkalian di Z_{n²} adalah 1, jadi akumulasi dimulai
    dari 1. Hasil masih TERENKRIPSI — jumlah suara tidak bocor.

    Returns:
        Ciphertext agregat (satu integer), E(Σ m_i).
    """
    acc = 1
    for c in ciphertexts:
        acc = pub.add(acc, c)  # acc = acc * c mod n²
    return acc


def decrypt_tally_value(c: int, priv: PrivateKey) -> int:
    """
    Dekripsi hasil tally (2.9):
        Hasil = D(Π C_i mod n²) = Σ m_i mod n
    """
    return priv.decrypt(c)
