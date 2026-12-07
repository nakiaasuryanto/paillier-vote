"""
Cross-check & pengujian implementasi native Paillier vs library python-paillier (phe).

Jalankan:  python crosscheck_phe.py   (dari folder backend/, pakai venv)

Isi pengujian (cocok diangkat ke bab pengujian skripsi):
  A. Uji properti kriptografis implementasi native (key kecil, cepat):
     1. D(E(m)) = m                        — correctness dekripsi (2.6)
     2. D(E(a)*E(b)) = a+b                 — sifat homomorphic (2.8)
     3. E(m) probabilistik: m sama, r beda -> C beda; m sama, r sama -> C sama
                                        (reproduksi klaim Tabel 2.2 skripsi)
  B. Cross-check antar implementasi pada p, q, g yang identik (g = n+1):
     - native bisa mendekripsi ciphertext phe, dan sebaliknya
  C. Simulasi e-voting end-to-end (3 kandidat) native vs phe vs ground truth
  D. Perbandingan waktu (key 2048-bit): keygen / encrypt / decrypt / tally

Keluar dengan exit code 1 jika ada pengujian gagal.
"""

import os
import sys
import time
import random
import statistics

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from phe import paillier as phe

from app.crypto import paillier_native as native
from app.crypto import (
    generate_keypair, encrypt_vote, tally_votes, decrypt_tally,
    serialize_public_key, deserialize_public_key,
    serialize_private_key, deserialize_private_key,
    serialize_encrypted_vote, deserialize_encrypted_vote,
)

random.seed(20260911)  # reproducible untuk laporan

FAILURES = []


def check(label, condition, detail=''):
    status = 'PASS' if condition else 'FAIL'
    mark = f'[{status}] {label}'
    if detail:
        mark += f'  -> {detail}'
    print(mark)
    if not condition:
        FAILURES.append(label)


def section(title):
    print(f'\n{"=" * 64}\n{title}\n{"=" * 64}')


# =====================================================================
# A. UJI PROPERTI IMPLEMENTASI NATIVE
# =====================================================================

def test_properties():
    section('A. Uji properti implementasi native (key 128-bit)')

    pub, priv = native.generate_keypair(key_size=128)
    n = pub.n
    n2 = pub.n2

    # Syarat kunci sesuai (2.1)-(2.4)
    check('A0a n = p*q', n == priv.p * priv.q)
    check('A0b λ = lcm(p-1, q-1)', priv.lam == native.lcm(priv.p - 1, priv.q - 1))
    check('A0c gcd(g, n) = 1 (g ∈ Z*_n²)', native.gcd(pub.g, n) == 1)
    check('A0d syarat (2.3): gcd(L(g^λ mod n²), n) = 1',
          native.gcd(native.L(pow(pub.g, priv.lam, n2), n), n) == 1)
    check('A0e μ·L(g^λ mod n²) ≡ 1 (mod n)',
          priv.mu * native.L(pow(pub.g, priv.lam, n2), n) % n == 1)

    # 1. D(E(m)) = m
    msgs = list(range(0, 30)) + [random.randrange(n) for _ in range(20)]
    ok = all(priv.decrypt(pub.encrypt(m)) == m for m in msgs)
    check('A1 D(E(m)) = m untuk 50 plaintext acak', ok)

    # 2. D(E(a)*E(b)) = a+b  — sifat homomorphic (2.8)
    pairs = [(random.randrange(n), random.randrange(n)) for _ in range(25)]
    ok = all(priv.decrypt(pub.add(pub.encrypt(a), pub.encrypt(b))) == (a + b) % n
             for a, b in pairs)
    check('A2 D(E(a)·E(b) mod n²) = (a+b) mod n untuk 25 pasangan acak', ok)

    # Tally berantai: D(Π E(m_i)) = Σ m_i mod n   — (2.8)/(2.9)
    msgs = [random.randrange(2**16) for _ in range(40)]
    ctally = native.tally([pub.encrypt(m) for m in msgs], pub)
    check('A3 D(Π E(m_i) mod n²) = Σ m_i mod n untuk 40 suara',
          priv.decrypt(ctally) == sum(msgs) % n)

    # 3. Probabilistik — reproduksi Tabel 2.2 skripsi
    m, r1, r2 = 8, 1046334137 % n, 3369841305 % n
    if native.gcd(r1, n) != 1 or native.gcd(r2, n) != 1:
        r1, r2 = 3, 5  # fallback untuk key uji kecil
    c1 = pub.encrypt(m, r=r1)
    c2 = pub.encrypt(m, r=r2)
    c3 = pub.encrypt(m, r=r1)
    check('A4a m sama + r beda -> ciphertext BEDA (probabilistik)', c1 != c2,
          f'C(r1)={c1 % 10**6}... C(r2)={c2 % 10**6}...')
    check('A4b m sama + r sama -> ciphertext IDENTIK (deterministik dgn r)',
          c1 == c3)


# =====================================================================
# B. CROSS-CHECK ANTAR IMPLEMENTASI (g = n+1)
# =====================================================================

def test_crosscheck():
    section('B. Cross-check native vs phe (p, q, g = n+1 identik)')

    p = native.generate_prime(256)
    q = native.generate_prime(256)
    while q == p or not (native.gcd(p, q - 1) == 1 and native.gcd(q, p - 1) == 1):
        q = native.generate_prime(256)

    n = p * q
    g = n + 1  # varian yang dipakai phe
    npub, npriv = native.derive_keypair(p, q, g)

    ppub = phe.PaillierPublicKey(n)
    ppriv = phe.PaillierPrivateKey(ppub, p, q)

    # Catatan: phe membatasi plaintext ke max_int (bit tanda untuk angka
    # negatif di EncodedNumber); native mendukung penuh Z_n. Pesan uji
    # dibatasi ke range phe agar apple-to-apple.
    msgs = [0, 1, 2, 7, 42, 255, 12345] + [random.randrange(n // 4) for _ in range(13)]

    # native mendekripsi ciphertext phe
    ok = all(npriv.decrypt(ppub.encrypt(m).ciphertext()) == m for m in msgs)
    check('B1 native D(phe_encrypt(m)) = m untuk 20 pesan', ok)

    # phe mendekripsi ciphertext native
    ok = all(ppriv.decrypt(phe.EncryptedNumber(ppub, npub.encrypt(m))) == m
             for m in msgs)
    check('B2 phe D(native_encrypt(m)) = m untuk 20 pesan', ok)

    # tally silang: native tally dari ciphertext phe, didekripsi phe
    votes = [[0, 1, 0], [1, 0, 0], [0, 0, 1], [0, 1, 0]]
    phe_cts = [[ppub.encrypt(v).ciphertext() for v in vote] for vote in votes]
    tally_per_col = [native.tally([row[j] for row in phe_cts], npub) for j in range(3)]
    phe_dec = [ppriv.decrypt(phe.EncryptedNumber(ppub, c)) for c in tally_per_col]
    check('B3 tally native atas ciphertext phe -> [2, 2, ...] cocok ground truth',
          phe_dec == [sum(v[j] for v in votes) for j in range(3)], f'hasil={phe_dec}')


# =====================================================================
# C. SIMULASI E-VOTING END-TO-END (modul wrapper, alur lengkap)
# =====================================================================

def test_end_to_end():
    section('C. Simulasi e-voting end-to-end via wrapper (key 512-bit)')

    num_voters, num_candidates = 40, 3
    true_choices = [random.randrange(num_candidates) for _ in range(num_voters)]
    ground_truth = [true_choices.count(j) for j in range(num_candidates)]

    pub, priv = generate_keypair(key_size=512)

    # Alur 3.c: encrypt one-hot (simulasi serialize/deserialize via DB)
    db_votes = []
    for choice in true_choices:
        enc = encrypt_vote(choice, num_candidates, pub)
        ser = serialize_encrypted_vote(enc)              # simpan ke DB
        db_votes.append(deserialize_encrypted_vote(ser, pub))  # muat dari DB

    # Alur 3.d: tally homomorphic (masih terenkripsi)
    tally = tally_votes(db_votes, pub)
    check('C1 hasil tally masih terenkripsi (≠ ground truth sebagai integer)',
          all(t != gt for t, gt in zip(tally, ground_truth)))

    # Alur 3.e: decrypt sekali
    results = decrypt_tally(tally, deserialize_private_key(
        serialize_private_key(priv), pub))
    check('C2 hasil decrypt = ground truth', results == ground_truth,
          f'hasil={results}, truth={ground_truth}')

    # Kunci roundtrip DB: public key dengan g = 1 + n
    pub2 = deserialize_public_key(serialize_public_key(pub))
    check('C3 roundtrip serialize public key (n, g) via DB',
          (pub2.n, pub2.g) == (pub.n, pub.g))

    # Bandingkan dengan phe pada skenario yang sama (key terpisah, hasil sama)
    ppub, ppriv = phe.generate_paillier_keypair(n_length=512)
    phe_votes = [[ppub.encrypt(v) for v in
                  [1 if j == c else 0 for j in range(num_candidates)]]
                 for c in true_choices]
    phe_tally = []
    for j in range(num_candidates):
        acc = phe_votes[0][j]
        for i in range(1, num_voters):
            acc = acc + phe_votes[i][j]
        phe_tally.append(ppriv.decrypt(acc))
    check('C4 phe menghasilkan ground truth yang sama', phe_tally == ground_truth,
          f'phe={phe_tally}')


# =====================================================================
# D. PERBANDINGAN WAKTU (KEY 2048-BIT, SKALA PRODUKSI PoC)
# =====================================================================

def test_timing():
    section('D. Perbandingan waktu native vs phe (key 2048-bit)')

    t0 = time.perf_counter()
    npub, npriv = native.generate_keypair(key_size=2048)
    t_native_keygen = time.perf_counter() - t0

    t0 = time.perf_counter()
    ppub, ppriv = phe.generate_paillier_keypair(n_length=2048)
    t_phe_keygen = time.perf_counter() - t0

    samples = 20
    t0 = time.perf_counter()
    ncs = [npub.encrypt(1) for _ in range(samples)]
    t_native_enc = (time.perf_counter() - t0) / samples

    t0 = time.perf_counter()
    pcs = [ppub.encrypt(1) for _ in range(samples)]
    t_phe_enc = (time.perf_counter() - t0) / samples

    t0 = time.perf_counter()
    _ = [npriv.decrypt(c) for c in ncs]
    t_native_dec = (time.perf_counter() - t0) / samples

    t0 = time.perf_counter()
    _ = [ppriv.decrypt(c) for c in pcs]
    t_phe_dec = (time.perf_counter() - t0) / samples

    # Tally 100 suara satu kolom (hanya native — perbandingan relatif)
    ct100 = [npub.encrypt(1) for _ in range(100)]
    t0 = time.perf_counter()
    _ = native.tally(ct100, npub)
    t_tally = time.perf_counter() - t0

    print(f'\n{"Operasi":<28}{"native":>12}{"phe":>12}')
    print('-' * 52)
    print(f'{"keygen 2048-bit":<28}{t_native_keygen:>10.2f}s{t_phe_keygen:>10.2f}s')
    print(f'{"enkripsi 1 ciphertext":<28}{t_native_enc * 1000:>9.2f}ms{t_phe_enc * 1000:>9.2f}ms')
    print(f'{"dekripsi 1 ciphertext":<28}{t_native_dec * 1000:>9.2f}ms{t_phe_dec * 1000:>9.2f}ms')
    print(f'{"tally 100 ciphertext":<28}{t_tally * 1000:>9.2f}ms{"—":>12}')

    # Sanity: operasi native benar pada key 2048-bit juga
    check('D1 D(E(1)) = 1 pada key 2048-bit', npriv.decrypt(ncs[0]) == 1)
    acc = native.tally(ncs, npub)
    check('D2 D(Π 20×E(1)) = 20 pada key 2048-bit', npriv.decrypt(acc) == 20)


if __name__ == '__main__':
    print('Cross-check Paillier native vs python-paillier (phe)')
    print(f'Python {sys.version.split()[0]}')

    test_properties()
    test_crosscheck()
    test_end_to_end()
    test_timing()

    section('RINGKASAN')
    if FAILURES:
        print(f'{len(FAILURES)} pengujian GAGAL: {FAILURES}')
        sys.exit(1)
    print('SEMUA pengujian LULUS.')
