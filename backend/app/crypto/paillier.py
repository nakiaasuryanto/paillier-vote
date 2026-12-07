"""
Wrapper kriptografi e-voting di atas implementasi native
(app.crypto.paillier_native) — Paillier cryptosystem yang dibangun
langsung dari persamaan skripsi (2.1)-(2.9), tanpa library kriptografi
eksternal.

Modul ini menyediakan fungsi-fungsi untuk:
1. Generate Paillier keypair          — (2.1)-(2.4), metodologi 3.a
2. Encrypt suara sebagai vektor one-hot — (2.5), metodologi 3.c
3. Homomorphic tally per kandidat     — (2.8), metodologi 3.d
4. Decrypt hasil tally                — (2.6)/(2.9), metodologi 3.e

DESAIN KRIPTOGRAFI - Per-Candidate Encryption:
===============================================
Setiap suara direpresentasikan sebagai vektor biner one-hot, dimana setiap
elemen vektor dienkripsi secara terpisah dengan nilai r acak yang berbeda.

Contoh untuk 3 kandidat, voter memilih kandidat ke-2 (index 1):
- Plaintext vote vector: [0, 1, 0]
- Encrypted vote vector: [E(0), E(1), E(0)]

Mengapa TIDAK menggunakan place-value encoding?
-----------------------------------------------
Pendekatan alternatif adalah place-value encoding, dimana suara untuk
kandidat berbeda diletakkan di digit berbeda dalam satu bilangan besar.
Contoh: kandidat 1 = E(1), kandidat 2 = E(10), kandidat 3 = E(100)

Masalah dengan place-value:
1. OVERFLOW: Jika ada 1000 voter memilih kandidat 3, tally = E(100000).
   Digit bisa "meluap" ke posisi kandidat berikutnya.
2. AMBIGUITAS: Sulit membedakan "10 suara kandidat 1" dari "1 suara
   kandidat 2" jika terjadi overflow.
3. KOMPLEKSITAS: Perlu hitung base aman berdasarkan jumlah voter maksimal.

Keunggulan per-candidate encryption:
1. TIDAK ADA OVERFLOW: setiap kandidat punya kolom ciphertext terpisah;
   tally maksimum = jumlah pemilih, jauh di bawah n.
2. TIDAK AMBIGUS: hasil tally langsung per kandidat.
3. SEDERHANA: penjumlahan homomorphic = perkalian ciphertext mod n² (2.8).

Catatan riwayat: modul ini sebelumnya memakai library python-paillier
(phe). Library tersebut masih dipertahankan HANYA sebagai pembanding
pada script crosscheck_phe.py, bukan bagian dari sistem yang berjalan.
"""

import json

from . import paillier_native as native


def generate_keypair(key_size: int = 2048):
    """
    Generate Paillier keypair untuk satu sesi Pemira — (2.1)-(2.4).

    Key ini di-generate sekali di awal election, BUKAN per voter.
    Public key digunakan untuk enkripsi semua suara.
    Private key digunakan HANYA di akhir untuk decrypt tally.

    Returns:
        tuple: (PublicKey, PrivateKey)
    """
    return native.generate_keypair(key_size=key_size)


def encrypt_vote(candidate_index: int, num_candidates: int, public_key) -> list:
    """
    Encrypt suara sebagai vektor one-hot — (2.5), metodologi 3.c.

    Membuat vektor biner dimana hanya elemen pada candidate_index yang
    bernilai 1, kemudian mengenkripsi setiap elemen secara terpisah
    dengan r acak yang berbeda per elemen (3.c.ii).

    Returns:
        list: List of ciphertext (integer), satu per kandidat
              encrypt_vote(1, 3, pk) -> [E(0), E(1), E(0)]
    """
    if candidate_index < 0 or candidate_index >= num_candidates:
        raise ValueError(f"Invalid candidate_index: {candidate_index}, must be 0-{num_candidates-1}")

    # Vektor one-hot (3.c.i)
    plaintext_vector = [0] * num_candidates
    plaintext_vector[candidate_index] = 1

    # Enkripsi per elemen, r berbeda untuk setiap elemen (3.c.ii)
    encrypted_vector = [public_key.encrypt(val) for val in plaintext_vector]

    return encrypted_vector


def tally_votes(all_encrypted_votes: list, public_key) -> list:
    """
    Homomorphic addition per kolom kandidat — (2.8), metodologi 3.d.

    Untuk setiap kandidat (kolom), kalikan seluruh ciphertext dari voter
    berbeda modulo n². Pada tahap ini hasil masih terenkripsi — tidak
    ada informasi jumlah suara yang bocor.

    Args:
        all_encrypted_votes: [[E(0),E(1),E(0)], [E(1),E(0),E(0)], ...]

    Returns:
        list: List of aggregated ciphertext per kandidat
    """
    if not all_encrypted_votes:
        return []

    num_candidates = len(all_encrypted_votes[0])

    # Akumulasi per kolom: mulai dari elemen netral 1, lalu
    # tally_j = Π_i C_{i,j} mod n²  untuk setiap kolom j  — (2.8)
    tallies = [1] * num_candidates
    for encrypted_vote in all_encrypted_votes:
        for j in range(num_candidates):
            tallies[j] = public_key.add(tallies[j], encrypted_vote[j])

    return tallies


def decrypt_tally(tally: list, private_key) -> list:
    """
    Decrypt hasil tally — (2.6)/(2.9), metodologi 3.e.

    Dilakukan HANYA sekali, setelah voting ditutup: satu dekripsi per
    kandidat membuka Σ m_i tanpa pernah membuka suara individual.

    Returns:
        list: Jumlah suara plaintext per kandidat
    """
    return [private_key.decrypt(encrypted_count) for encrypted_count in tally]


# ==================
# SERIALIZATION
# ==================
# Fungsi untuk menyimpan dan memuat key/ciphertext dari database.
# Public key menyimpan g (= 1 + n, Teorema 2.30) untuk kompatibilitas;
# private key menyimpan p, q, g lalu menurunkan λ dan μ ulang saat load —
# derivasi (2.2)-(2.4) yang sama dijalankan lagi, bukan disimpan mentah.

def serialize_public_key(public_key) -> str:
    """Serialize public key (n, g) ke JSON string."""
    return json.dumps({
        'n': str(public_key.n),
        'g': str(public_key.g)
    })


def deserialize_public_key(data: str):
    """Deserialize public key dari JSON string di database."""
    parsed = json.loads(data)
    if 'g' not in parsed:
        raise ValueError(
            'Key lama format python-paillier (tanpa g). '
            'Jalankan reset election lalu generate key ulang.'
        )
    return native.PublicKey(int(parsed['n']), int(parsed['g']))


def serialize_private_key(private_key) -> str:
    """
    Serialize private key ke JSON string.

    CATATAN KEAMANAN:
    Di produksi, private key TIDAK BOLEH disimpan di database yang sama
    dengan votes. Gunakan threshold cryptography / HSM / multi-party
    authorization.
    """
    return json.dumps({
        'p': str(private_key.p),
        'q': str(private_key.q),
        'g': str(private_key.public_key.g)
    })


def deserialize_private_key(data: str, public_key):
    """
    Deserialize private key dari JSON string di database.

    λ dan μ diturunkan ulang dari (p, q, g) memakai (2.2)-(2.4).
    """
    parsed = json.loads(data)
    p, q, g = int(parsed['p']), int(parsed['q']), int(parsed['g'])
    pub, priv = native.derive_keypair(p, q, g)
    return priv


def serialize_encrypted_vote(encrypted_vote: list) -> list:
    """
    Serialize encrypted vote vector ke list of JSON strings untuk DB.
    """
    return [json.dumps({'ciphertext': str(c)}) for c in encrypted_vote]


def deserialize_encrypted_vote(serialized: list, public_key) -> list:
    """
    Deserialize encrypted vote dari list of JSON strings di database.

    public_key tetap diterima agar signature kompatibel dengan kode
    lama; ciphertext native sudah integer penuh sehingga tidak perlu
    konteks kunci untuk merekonstruksi objek.
    """
    return [int(json.loads(item)['ciphertext']) for item in serialized]
