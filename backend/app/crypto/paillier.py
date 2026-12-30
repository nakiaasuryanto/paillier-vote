"""Wrapper e-voting di atas paillier_native."""

import json

from . import paillier_native as native


def generate_keypair(key_size: int = 2048):
    """Generate keypair Paillier."""
    return native.generate_keypair(key_size=key_size)


def encrypt_vote(candidate_index: int, num_candidates: int, public_key) -> list:
    """Enkripsi suara sebagai vektor one-hot."""
    if candidate_index < 0 or candidate_index >= num_candidates:
        raise ValueError(f"Invalid candidate_index: {candidate_index}, must be 0-{num_candidates-1}")

    # Vektor one-hot (3.c.i)
    plaintext_vector = [0] * num_candidates
    plaintext_vector[candidate_index] = 1

    # Enkripsi per elemen, r berbeda untuk setiap elemen (3.c.ii)
    encrypted_vector = [public_key.encrypt(val) for val in plaintext_vector]

    return encrypted_vector


def tally_votes(all_encrypted_votes: list, public_key) -> list:
    """Penjumlahan homomorfik per kolom kandidat."""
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
    """Dekripsi hasil tally per kandidat."""
    return [private_key.decrypt(encrypted_count) for encrypted_count in tally]


# === SERIALIZATION ===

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
    """Serialize private key ke JSON."""
    return json.dumps({
        'p': str(private_key.p),
        'q': str(private_key.q),
        'g': str(private_key.public_key.g)
    })


def deserialize_private_key(data: str, public_key):
    """Deserialize private key dari JSON."""
    parsed = json.loads(data)
    p, q, g = int(parsed['p']), int(parsed['q']), int(parsed['g'])
    pub, priv = native.derive_keypair(p, q, g)
    return priv


def serialize_encrypted_vote(encrypted_vote: list) -> list:
    """Serialize encrypted vote ke list JSON."""
    return [json.dumps({'ciphertext': str(c)}) for c in encrypted_vote]


def deserialize_encrypted_vote(serialized: list, public_key) -> list:
    """Deserialize encrypted vote dari list JSON."""
    return [int(json.loads(item)['ciphertext']) for item in serialized]
