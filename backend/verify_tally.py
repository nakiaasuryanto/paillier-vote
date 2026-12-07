#!/usr/bin/env python3
"""
Verifier independen untuk homomorphic tally (Paillier).

Siapapun bisa menjalankan ini untuk membuktikan bahwa E(total) yang
diumumkan memang = perkalian semua ciphertext suara — TANPA private
key, TANPA akses database, TANPA kode kripto aplikasi.

Data yang dipakai (semuanya publik):
  1. GET /api/admin/public-key  → n        (modulus, 2048-bit)
  2. GET /api/admin/ballots     → v_i[j]   (ciphertext tiap suara, anonim)
  3. GET /api/admin/results     → E(total) (ciphertext agregat yang diumumin)

Yang dihitung ulang dari nol (aritmetika bigint standar Python):

    E(total)_j = v_1[j] · v_2[j] ⋯ v_m[j]  (mod n²)

PASS = hasil kali ballot box cocok persis dengan E(total) yang
diumumkan → tally jujur, tidak ada suara ditambah/dikurang/diubah.

Cara pakai:
    python3 verify_tally.py                    # default http://localhost:5001
    python3 verify_tally.py http://host:port
"""

import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else 'http://localhost:5001'


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=15) as r:
        return json.load(r)


def ct_str(serialized):
    """Ambil angka ciphertext dari serialisasi JSON '{"ciphertext": "..."}'."""
    if isinstance(serialized, str):
        return int(json.loads(serialized)['ciphertext'])
    return int(serialized)


def main():
    print(f'verifier independen — paillier homomorphic tally')
    print(f'server: {BASE}')
    print()

    # 1. Public key
    try:
        pk = get('/api/admin/public-key')
        n = int(pk['n'])
    except Exception as e:
        print(f'GAGAL: tidak bisa ambil public key ({e})')
        print('       generate keys dulu di halaman admin.')
        sys.exit(1)
    n2 = n * n
    print(f'public key : n = {len(str(n))} digit ({n.bit_length()} bit)')

    # 2. Ballot box
    data = get('/api/admin/ballots')
    ballots = data['ballots']
    if not ballots:
        print('GAGAL: ballot box kosong — belum ada suara.')
        sys.exit(1)
    cols = len(ballots[0]['encrypted_vote'])
    print(f'ballot box : {data["count"]} suara × {cols} kandidat')

    # 3. E(total) yang diumumkan
    results = get('/api/admin/results')
    announced = results.get('encrypted_tally')
    if not announced:
        print('GAGAL: belum ada E(total) — jalankan tally dulu.')
        sys.exit(1)
    print(f'diumumkan  : {len(announced)} nilai E(total)')

    # === Hitung ulang dari nol — satu-satunya operasi: kali & mod ===
    print()
    print('menghitung ulang  E(total)_j = v_1[j] · v_2[j] ⋯ v_m[j]  mod n² ...')
    recomputed = [1] * cols
    for b in ballots:
        for j in range(cols):
            recomputed[j] = (recomputed[j] * ct_str(b['encrypted_vote'][j])) % n2

    # === Bandingkan dengan yang diumumkan ===
    all_ok = True
    print()
    print(f'{"kandidat":<10} {"recomputed == diumumkan?":<24} hasil')
    print('-' * 52)
    for j in range(cols):
        mine = recomputed[j]
        theirs = ct_str(announced[j])
        ok = mine == theirs
        all_ok = all_ok and ok
        tail = str(mine)[-12:]
        print(f'j={j+1:<7} {"COCCOK ✓" if ok else "BEDA ✗":<24} ...{tail}')

    print('-' * 52)
    if all_ok:
        print('VERIFIED ✓  hasil kali seluruh ballot box = E(total) yang')
        print('            diumumkan. Tally jujur — bisa dicek siapapun,')
        print('            cukup public key, tanpa private key.')
    else:
        print('GAGAL ✗  ada kolom yang tidak cocok — tally diragukan!')
        sys.exit(1)


if __name__ == '__main__':
    main()
