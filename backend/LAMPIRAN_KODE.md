# Lampiran Kode Program

Dokumen ini berisi kode program implementasi Paillier Homomorphic Encryption
untuk sistem e-voting, disusun sesuai urutan pembahasan pada skripsi.

---

## Kode Program untuk Algoritma Euclidean, Algoritma Euclidean Diperluas, dan Invers Multiplikatif Modular

```python
def gcd(a: int, b: int) -> int:
    """
    Greatest Common Divisor via algoritma Euclidean.
    Membagi berulang kali dan mengambil sisa pembagian hingga sisa nol;
    sisa terakhir yang bukan nol adalah gcd.
    """
    while b != 0:
        a, b = b, a % b
    return a


def lcm(a: int, b: int) -> int:
    """
    Least Common Multiple, dipakai untuk λ = lcm(p-1, q-1) pada persamaan (2.2).
    Identitas: lcm(a, b) * gcd(a, b) = a * b
    """
    return a * b // gcd(a, b)


def extended_gcd(a: int, b: int) -> tuple:
    """
    Extended Euclidean algorithm.
    Mengembalikan (g, x, y) sehingga: a*x + b*y = g = gcd(a, b)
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
    Dipakai untuk menghitung μ pada persamaan (2.4):
        μ = (L(g^λ mod n²))^-1 mod n
    """
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"invers modular tidak ada: gcd({a}, {m}) = {g} != 1")
    return x % m
```

---

## Kode Program untuk Pembangkitan Bilangan Prima Besar

```python
import secrets

# Basis kecil untuk pre-filter (mempercepat Miller-Rabin)
_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61,
    67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137,
    139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """
    Uji primalitas probabilistik Miller-Rabin.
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
    1. Pilih kandidat ganjil acak `bits` bit
    2. Saring dengan basis kecil sebelum Miller-Rabin
    3. Uji Miller-Rabin; ulang sampai dapat prima
    """
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if any(candidate % p == 0 for p in _SMALL_PRIMES if p != candidate):
            continue
        if is_probable_prime(candidate):
            return candidate
```

---

## Kode Program untuk Pembangkitan Pasangan Public Key dan Private Key

```python
def L(u: int, n: int) -> int:
    """Fungsi L: L(u) = (u - 1) / n"""
    return (u - 1) // n


class PublicKey:
    """Kunci publik Paillier (n, g)."""
    def __init__(self, n: int, g: int):
        self.n = n
        self.g = g
        self.n2 = n * n


class PrivateKey:
    """Kunci privat Paillier (λ, μ)."""
    def __init__(self, pub: PublicKey, lam: int, mu: int, p: int = None, q: int = None):
        self.public_key = pub
        self.lam = lam   # λ = lcm(p-1, q-1)
        self.mu = mu     # μ = (L(g^λ mod n²))^-1 mod n
        self.p = p
        self.q = q


def generate_keypair(key_size: int = 2048) -> tuple:
    """
    Pembangkitan kunci Paillier sesuai persamaan (2.1)-(2.4).

    Langkah:
    1. Pilih dua prima besar p, q dengan syarat gcd(pq, (p-1)(q-1)) = 1
    2. Hitung n = p * q                           -- persamaan (2.1)
    3. Hitung λ = lcm(p-1, q-1)                   -- persamaan (2.2)
    4. Tetapkan g = 1 + n (Teorema 2.30)
    5. Hitung μ = (L(g^λ mod n²))^-1 mod n        -- persamaan (2.4)
    """
    half = key_size // 2

    # Pilih p, q prima dengan syarat gcd(pq, (p-1)(q-1)) = 1
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        if gcd(p, q - 1) == 1 and gcd(q, p - 1) == 1:
            break

    n = p * q                      # persamaan (2.1)
    n2 = n * n
    lam = lcm(p - 1, q - 1)        # persamaan (2.2)
    g = 1 + n                      # Teorema 2.30

    # persamaan (2.4): μ = (L(g^λ mod n²))^-1 mod n
    gl = L(pow(g, lam, n2), n)
    mu = mod_inverse(gl, n)

    pub = PublicKey(n, g)
    priv = PrivateKey(pub, lam, mu, p=p, q=q)
    return pub, priv
```

---

## Kode Program untuk Autentikasi Pemilih

```python
from flask import Blueprint, request, jsonify, session
from app.models import Voter

bp = Blueprint('auth', __name__)


@bp.route('/login', methods=['POST'])
def login():
    """Login voter dengan NIK dan password."""
    data = request.get_json()
    nik = data.get('nik', '').strip()
    password = data.get('password', '').strip()

    # Validasi input
    if not nik or not password:
        return jsonify({
            'success': False,
            'error': 'NIK dan password wajib diisi'
        }), 400

    # Cari voter di database
    voter = Voter.query.filter_by(nik=nik).first()
    if not voter:
        return jsonify({
            'success': False,
            'error': 'NIK belum terdaftar'
        }), 401

    # Validasi password
    if voter.password != password:
        return jsonify({
            'success': False,
            'error': 'Password salah'
        }), 401

    # Set session
    session['voter_id'] = voter.id
    session['nik'] = voter.nik

    return jsonify({
        'success': True,
        'voter': voter.to_dict()
    })
```

---

## Kode Program untuk Pengkodean Suara One-Hot dan Enkripsi Suara

```python
import secrets


class PublicKey:
    """Kunci publik Paillier (n, g)."""

    def encrypt(self, m: int, r: int = None) -> int:
        """
        Enkripsi sesuai persamaan (2.5): C = g^m · r^n mod n²

        r dipilih acak dari Z*_n secara seragam dan berbeda untuk
        setiap enkripsi — inilah yang membuat skema ini probabilistik.
        """
        if r is None:
            while True:
                r = 1 + secrets.randbelow(self.n - 1)
                if gcd(r, self.n) == 1:
                    break

        # C = g^m · r^n mod n²
        return pow(self.g, m, self.n2) * pow(r, self.n, self.n2) % self.n2


def encrypt_vote(candidate_index: int, num_candidates: int, public_key) -> list:
    """
    Encrypt suara sebagai vektor one-hot.

    Membuat vektor biner dimana hanya elemen pada candidate_index yang
    bernilai 1, kemudian mengenkripsi setiap elemen secara terpisah
    dengan r acak yang berbeda per elemen.

    Contoh: encrypt_vote(1, 3, pk) -> [E(0), E(1), E(0)]
    """
    # Vektor one-hot
    plaintext_vector = [0] * num_candidates
    plaintext_vector[candidate_index] = 1

    # Enkripsi per elemen, r berbeda untuk setiap elemen
    encrypted_vector = [public_key.encrypt(val) for val in plaintext_vector]

    return encrypted_vector
```

---

## Kode Program untuk Penyimpanan Cipherteks Suara ke dalam Basis Data

```python
import json
from datetime import datetime
from app import db


class Vote(db.Model):
    """Model untuk menyimpan suara terenkripsi."""
    __tablename__ = 'votes'

    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.Integer, db.ForeignKey('voters.id'), nullable=False)
    encrypted_vote = db.Column(db.JSON, nullable=False)  # Array of ciphertext
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


def serialize_encrypted_vote(encrypted_vote: list) -> list:
    """Serialize encrypted vote vector ke list of JSON strings untuk DB."""
    return [json.dumps({'ciphertext': str(c)}) for c in encrypted_vote]


def deserialize_encrypted_vote(serialized: list, public_key) -> list:
    """Deserialize encrypted vote dari list of JSON strings di database."""
    return [int(json.loads(item)['ciphertext']) for item in serialized]


# Proses penyimpanan suara
def save_vote(voter_id: int, encrypted_vector: list):
    """Simpan suara terenkripsi ke database."""
    serialized_vote = serialize_encrypted_vote(encrypted_vector)

    vote = Vote(
        voter_id=voter_id,
        encrypted_vote=serialized_vote
    )
    db.session.add(vote)
    db.session.commit()
```

---

## Kode Program untuk Penjumlahan Suara secara Homomorfik

```python
class PublicKey:
    """Kunci publik Paillier (n, g)."""

    def add(self, c1: int, c2: int) -> int:
        """
        Penjumlahan homomorfik dua ciphertext sesuai persamaan (2.8):
            E(m1) · E(m2) mod n² = E(m1 + m2 mod n)

        Perkalian ciphertext di Z_{n²} = penjumlahan plaintext di Z_n.
        """
        return c1 * c2 % self.n2


def tally(ciphertexts: list, pub: PublicKey) -> int:
    """
    Penjumlahan homomorfik seluruh ciphertext satu kolom kandidat.
    Sesuai persamaan (2.8):
        Tally = Π_{i=1}^{T} C_i mod n² = E(Σ_{i=1}^{T} m_i)

    Hasil masih terenkripsi — jumlah suara tidak bocor.
    """
    acc = 1  # Elemen netral perkalian di Z_{n²}
    for c in ciphertexts:
        acc = pub.add(acc, c)
    return acc


def tally_votes(all_encrypted_votes: list, public_key) -> list:
    """
    Homomorphic addition per kolom kandidat.

    Untuk setiap kandidat (kolom), kalikan seluruh ciphertext dari voter
    berbeda modulo n². Hasil masih terenkripsi.

    Args:
        all_encrypted_votes: [[E(0),E(1),E(0)], [E(1),E(0),E(0)], ...]

    Returns:
        list: List of aggregated ciphertext per kandidat
    """
    if not all_encrypted_votes:
        return []

    num_candidates = len(all_encrypted_votes[0])
    tallies = [1] * num_candidates  # Elemen netral

    for encrypted_vote in all_encrypted_votes:
        for j in range(num_candidates):
            tallies[j] = public_key.add(tallies[j], encrypted_vote[j])

    return tallies
```

---

## Kode Program untuk Dekripsi Hasil Penjumlahan Suara

```python
def L(u: int, n: int) -> int:
    """Fungsi L: L(u) = (u - 1) / n"""
    return (u - 1) // n


class PrivateKey:
    """Kunci privat Paillier (λ, μ)."""

    def decrypt(self, c: int) -> int:
        """
        Dekripsi sesuai persamaan (2.6):
            m = L(C^λ mod n²) · μ mod n

        Mengembalikan plaintext m dari ciphertext C.
        """
        n = self.public_key.n
        n2 = self.public_key.n2
        return L(pow(c, self.lam, n2), n) * self.mu % n


def decrypt_tally(tally: list, private_key) -> list:
    """
    Decrypt hasil tally sesuai persamaan (2.9).

    Dilakukan sekali setelah voting ditutup: satu dekripsi per
    kandidat membuka Σ m_i tanpa pernah membuka suara individual.

    Returns:
        list: Jumlah suara plaintext per kandidat
    """
    return [private_key.decrypt(encrypted_count) for encrypted_count in tally]
```

---

## Kode Program untuk Verifikasi Independen Hasil Penjumlahan Suara

```javascript
// Verifikasi di browser menggunakan BigInt — tidak butuh private key
async function runBrowserVerify(announcedCts) {
  // Ambil public key dan semua ballot dari server
  const [pkRes, ballotsRes] = await Promise.all([
    fetch('/api/admin/public-key'),
    fetch('/api/admin/ballots')
  ]);
  const pk = await pkRes.json();
  const bdata = await ballotsRes.json();

  // Hitung n²
  const n2 = BigInt(pk.n) * BigInt(pk.n);
  const cols = announcedCts.length;

  // Inisialisasi akumulator per kolom
  const products = Array.from({ length: cols }, () => BigInt(1));

  // Kalikan semua ciphertext per kolom
  for (const ballot of bdata.ballots) {
    ballot.encrypted_vote.forEach((ciphertext, j) => {
      if (j < cols) {
        const c = BigInt(JSON.parse(ciphertext).ciphertext);
        products[j] = (products[j] * c) % n2;
      }
    });
  }

  // Bandingkan dengan hasil yang diumumkan
  let allOk = true;
  announcedCts.forEach((announced, j) => {
    const ok = BigInt(announced) === products[j];
    allOk = allOk && ok;
    console.log(`Kandidat ${j+1}: ${ok ? 'COCOK' : 'TIDAK COCOK'}`);
  });

  return allOk;
}
```

---

## Kode Program untuk Pengujian Implementasi Paillier Cryptosystem

```python
"""
Pengujian properti kriptografis implementasi Paillier.
"""

def test_decryption_correctness(pub, priv):
    """Uji D(E(m)) = m untuk berbagai plaintext."""
    messages = list(range(0, 30)) + [random.randrange(pub.n) for _ in range(20)]
    for m in messages:
        c = pub.encrypt(m)
        decrypted = priv.decrypt(c)
        assert decrypted == m, f"D(E({m})) = {decrypted} != {m}"
    print("[PASS] D(E(m)) = m untuk 50 plaintext")


def test_homomorphic_addition(pub, priv):
    """Uji D(E(a) · E(b)) = a + b untuk berbagai pasangan."""
    pairs = [(random.randrange(pub.n), random.randrange(pub.n)) for _ in range(25)]
    for a, b in pairs:
        c_a = pub.encrypt(a)
        c_b = pub.encrypt(b)
        c_sum = pub.add(c_a, c_b)
        decrypted = priv.decrypt(c_sum)
        expected = (a + b) % pub.n
        assert decrypted == expected, f"D(E({a}) · E({b})) = {decrypted} != {expected}"
    print("[PASS] D(E(a) · E(b)) = (a + b) mod n untuk 25 pasangan")


def test_probabilistic_encryption(pub):
    """Uji sifat probabilistik: m sama, r beda -> ciphertext beda."""
    m = 42
    c1 = pub.encrypt(m)
    c2 = pub.encrypt(m)
    assert c1 != c2, "Ciphertext harus berbeda untuk r berbeda"
    print("[PASS] Enkripsi bersifat probabilistik")


def test_homomorphic_tally(pub, priv):
    """Uji tally homomorfik: D(Π E(m_i)) = Σ m_i."""
    messages = [random.randrange(2**16) for _ in range(40)]
    ciphertexts = [pub.encrypt(m) for m in messages]

    # Tally = perkalian semua ciphertext
    tally_result = tally(ciphertexts, pub)

    # Decrypt tally
    decrypted = priv.decrypt(tally_result)
    expected = sum(messages) % pub.n

    assert decrypted == expected, f"Tally: {decrypted} != {expected}"
    print("[PASS] D(Π E(m_i)) = Σ m_i mod n untuk 40 suara")


if __name__ == '__main__':
    pub, priv = generate_keypair(key_size=512)

    test_decryption_correctness(pub, priv)
    test_homomorphic_addition(pub, priv)
    test_probabilistic_encryption(pub)
    test_homomorphic_tally(pub, priv)

    print("\nSEMUA PENGUJIAN LULUS.")
```
