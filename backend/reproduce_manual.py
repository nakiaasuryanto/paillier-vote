#!/usr/bin/env python3
"""
Reproduksi perhitungan manual Bab 4 skripsi.

Skrip ini mereproduksi seluruh langkah perhitungan manual yang disajikan
di Bab 4 skripsi, menggunakan parameter tetap sehingga hasilnya dapat
diverifikasi terhadap naskah.

Parameter tetap (sesuai Bab 4):
    p = 7, q = 11, g = 78 (= 1 + n, Teorema 2.30)
    M = 3 kandidat, N = 10 pemilih
    Pilihan pemilih P1..P10 (nomor kandidat 1-indexed):
        [1, 2, 1, 3, 1, 2, 1, 3, 2, 1]
    Nilai r_{i,j} deterministik per pemilih per kandidat.

Jalankan:  python reproduce_manual.py   (dari folder backend/, pakai venv)
"""

import os
import sys

# Import paillier_native langsung tanpa melalui app (menghindari dependensi Flask)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app', 'crypto'))

import paillier_native as native


# =============================================================================
# PARAMETER TETAP (BAB 4 SKRIPSI)
# =============================================================================

P = 7                # bilangan prima pertama
Q = 11               # bilangan prima kedua
G = 78               # g = 1 + n = 1 + 77 = 78 (Teorema 2.30)

M = 3                # jumlah kandidat
N = 10               # jumlah pemilih

# Pilihan pemilih (1-indexed: kandidat 1, 2, atau 3)
CHOICES = [1, 2, 1, 3, 1, 2, 1, 3, 2, 1]

# Nilai r_{i,j} — baris = pemilih (i=0..9), kolom = kandidat (j=0..2)
R_VALUES = [
    [10, 27, 43],   # P1
    [73, 54,  9],   # P2
    [19, 51, 52],   # P3
    [47, 36, 48],   # P4
    [64, 41, 50],   # P5
    [38, 20,  2],   # P6
    [65,  8, 75],   # P7
    [25, 69, 57],   # P8
    [53, 59, 74],   # P9
    [60, 17, 12],   # P10
]


def section(title: str):
    print(f'\n{"=" * 70}')
    print(f'{title}')
    print(f'{"=" * 70}')


def main():
    print('Reproduksi Perhitungan Manual Bab 4 Skripsi')
    print('Paillier Cryptosystem untuk E-Voting')
    print()

    # =========================================================================
    # 1. PEMBANGKITAN KUNCI (Subbab 2.4.1 / Metodologi 3.a)
    # =========================================================================
    section('1. PEMBANGKITAN KUNCI')

    n = P * Q
    n2 = n * n
    lam = native.lcm(P - 1, Q - 1)

    print(f'Input:')
    print(f'    p = {P}')
    print(f'    q = {Q}')
    print()

    # Persamaan (2.1): n = p * q
    print(f'Persamaan (2.1): n = p × q')
    print(f'    n = {P} × {Q} = {n}')
    print(f'    n² = {n}² = {n2}')
    print()

    # Persamaan (2.2): λ = lcm(p-1, q-1)
    print(f'Persamaan (2.2): λ = lcm(p−1, q−1)')
    print(f'    λ = lcm({P-1}, {Q-1}) = {lam}')
    print()

    # g = 1 + n (Teorema 2.30)
    g = 1 + n
    assert g == G, f'g harus {G}, bukan {g}'
    print(f'Teorema 2.30: g = 1 + n')
    print(f'    g = 1 + {n} = {g}')
    print()

    # Verifikasi syarat (2.3): gcd(L(g^λ mod n²), n) = 1
    g_lam = pow(g, lam, n2)
    L_g_lam = native.L(g_lam, n)
    gcd_check = native.gcd(L_g_lam, n)
    print(f'Verifikasi syarat (2.3): gcd(L(g^λ mod n²), n) = 1')
    print(f'    g^λ mod n² = {g}^{lam} mod {n2} = {g_lam}')
    print(f'    L(g^λ mod n²) = ({g_lam} − 1) / {n} = {L_g_lam}')
    print(f'    gcd({L_g_lam}, {n}) = {gcd_check}  ✓')
    print()

    # Persamaan (2.4): μ = (L(g^λ mod n²))^-1 mod n
    mu = native.mod_inverse(L_g_lam, n)
    print(f'Persamaan (2.4): μ = (L(g^λ mod n²))^−1 mod n')
    print(f'    μ = {L_g_lam}^−1 mod {n} = {mu}')
    print(f'    Verifikasi: {L_g_lam} × {mu} mod {n} = {(L_g_lam * mu) % n}  ✓')
    print()

    # Derive keypair menggunakan implementasi native
    pub, priv = native.derive_keypair(P, Q, G)
    print(f'Hasil pembangkitan kunci:')
    print(f'    Public key  (n, g) = ({pub.n}, {pub.g})')
    print(f'    Private key (λ, μ) = ({priv.lam}, {priv.mu})')

    # =========================================================================
    # 2. ENKRIPSI SUARA (Subbab 2.4.2 / Metodologi 3.c)
    # =========================================================================
    section('2. ENKRIPSI SUARA (VEKTOR ONE-HOT)')

    print(f'Jumlah kandidat M = {M}')
    print(f'Jumlah pemilih  N = {N}')
    print()
    print(f'Pilihan pemilih (1-indexed):')
    print(f'    {CHOICES}')
    print()

    # Ground truth: hitung suara manual
    ground_truth = [CHOICES.count(j+1) for j in range(M)]
    print(f'Ground truth (hitung langsung):')
    for j in range(M):
        voters_j = [i+1 for i, c in enumerate(CHOICES) if c == j+1]
        print(f'    Kandidat {j+1}: {ground_truth[j]} suara (pemilih {voters_j})')
    print()

    # Enkripsi per pemilih
    print(f'Persamaan (2.5): C = g^m · r^n mod n²')
    print(f'Untuk g = 1 + n: g^m = (1+n)^m ≡ 1 + mn (mod n²) [Teorema 2.30]')
    print()

    encrypted_votes = []  # [N][M] ciphertext
    for i in range(N):
        choice = CHOICES[i]  # 1-indexed
        onehot = [1 if j+1 == choice else 0 for j in range(M)]
        voter_cts = []

        print(f'Pemilih P{i+1} memilih kandidat {choice}:')
        print(f'    Vektor one-hot: {onehot}')

        for j in range(M):
            m = onehot[j]
            r = R_VALUES[i][j]

            # Verifikasi r ∈ Z*_n
            assert native.gcd(r, n) == 1, f'r={r} bukan anggota Z*_n'

            # Enkripsi: C = g^m · r^n mod n²
            c = pub.encrypt(m, r=r)
            voter_cts.append(c)

            # Hitung komponen untuk verifikasi
            g_m = pow(g, m, n2)
            r_n = pow(r, n, n2)
            c_manual = (g_m * r_n) % n2

            print(f'    c_{i+1},{j+1} = g^{m} · {r}^{n} mod {n2}')
            print(f'           = {g_m} · {r_n} mod {n2}')
            print(f'           = {c_manual}')
            assert c == c_manual, f'Mismatch: {c} != {c_manual}'

        encrypted_votes.append(voter_cts)
        print()

    # =========================================================================
    # 3. TALLY HOMOMORFIK (Subbab 2.4.5 / Metodologi 3.d)
    # =========================================================================
    section('3. TALLY HOMOMORFIK (MASIH TERENKRIPSI)')

    print(f'Persamaan (2.8): T_j = Π c_{{i,j}} mod n²')
    print()

    tallies = []
    for j in range(M):
        print(f'Kandidat {j+1}:')

        # Akumulasi bertahap: T_j^(0) = 1, T_j^(i) = T_j^(i-1) · c_{i,j} mod n²
        acc = 1
        for i in range(N):
            c_ij = encrypted_votes[i][j]
            acc_prev = acc
            acc = (acc * c_ij) % n2
            print(f'    T_{j+1}^({i+1}) = T_{j+1}^({i}) · c_{i+1},{j+1} mod n²')
            print(f'           = {acc_prev} · {c_ij} mod {n2}')
            print(f'           = {acc}')

        tallies.append(acc)
        print(f'    → T_{j+1} = {acc}')
        print()

    # =========================================================================
    # 4. DEKRIPSI HASIL (Subbab 2.4.3 / Metodologi 3.e)
    # =========================================================================
    section('4. DEKRIPSI HASIL TALLY')

    print(f'Persamaan (2.6)/(2.9): m_j = L(T_j^λ mod n²) · μ mod n')
    print()

    results = []
    for j in range(M):
        T_j = tallies[j]

        # Langkah 1: T_j^λ mod n²
        T_lam = pow(T_j, lam, n2)

        # Langkah 2: L(T_j^λ mod n²)
        L_T = native.L(T_lam, n)

        # Langkah 3: m_j = L(T_j^λ mod n²) · μ mod n
        m_j = (L_T * mu) % n

        print(f'Kandidat {j+1}:')
        print(f'    T_{j+1}^λ mod n² = {T_j}^{lam} mod {n2} = {T_lam}')
        print(f'    L(T_{j+1}^λ mod n²) = ({T_lam} − 1) / {n} = {L_T}')
        print(f'    m_{j+1} = {L_T} · {mu} mod {n} = {m_j}')
        print()

        results.append(m_j)

        # Verifikasi dengan implementasi native
        m_native = priv.decrypt(T_j)
        assert m_j == m_native, f'Mismatch dekripsi: {m_j} != {m_native}'

    # =========================================================================
    # 5. VERIFIKASI HASIL
    # =========================================================================
    section('5. VERIFIKASI HASIL')

    print(f'Hasil dekripsi:')
    for j in range(M):
        print(f'    Kandidat {j+1}: {results[j]} suara')
    print()

    print(f'Ground truth:')
    for j in range(M):
        print(f'    Kandidat {j+1}: {ground_truth[j]} suara')
    print()

    if results == ground_truth:
        print('✓ HASIL DEKRIPSI = GROUND TRUTH')
        print()
        print('Perhitungan manual Bab 4 skripsi berhasil direproduksi.')
    else:
        print('✗ GAGAL: hasil tidak cocok!')
        sys.exit(1)

    # =========================================================================
    # 6. RINGKASAN UNTUK TABEL SKRIPSI
    # =========================================================================
    section('6. RINGKASAN UNTUK TABEL SKRIPSI')

    print('Tabel Enkripsi Suara (c_{i,j}):')
    print(f'{"Pemilih":<10}', end='')
    for j in range(M):
        print(f'{"K" + str(j+1):>12}', end='')
    print()
    print('-' * (10 + 12 * M))
    for i in range(N):
        print(f'P{i+1:<9}', end='')
        for j in range(M):
            print(f'{encrypted_votes[i][j]:>12}', end='')
        print()
    print()

    print('Tabel Tally Terenkripsi:')
    for j in range(M):
        print(f'    T_{j+1} = {tallies[j]}')
    print()

    print('Tabel Hasil Akhir:')
    print(f'{"Kandidat":<12}{"Suara":>8}')
    print('-' * 20)
    for j in range(M):
        print(f'K{j+1:<11}{results[j]:>8}')


if __name__ == '__main__':
    main()
