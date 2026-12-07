"""
Model Vote untuk menyimpan suara terenkripsi.

DESAIN KRIPTOGRAFI:
Setiap suara direpresentasikan sebagai vektor one-hot yang dienkripsi per elemen.
Contoh untuk 3 kandidat, voter memilih kandidat 2:
- Plaintext: [0, 1, 0]
- Encrypted: [E(0), E(1), E(0)]

Pendekatan ini dipilih karena:
1. Menghindari ambiguitas dari place-value encoding (E(1), E(10), E(100))
2. Menghindari overflow pada jumlah suara besar atau kandidat banyak
3. Setiap kandidat punya "kolom" ciphertext sendiri yang di-tally terpisah
"""

from datetime import datetime
from app import db


class Vote(db.Model):
    """
    Model untuk menyimpan suara terenkripsi.

    Attributes:
        id: Primary key
        voter_id: Foreign key ke voter (untuk audit, bukan untuk link ke pilihan)
        encrypted_vote: Array of ciphertexts (JSONB), satu per kandidat
        created_at: Timestamp voting

    CATATAN:
    - encrypted_vote berisi list of strings, masing-masing adalah ciphertext
      Paillier yang sudah di-serialize
    - Urutan elemen sesuai dengan nomor_urut kandidat
    - Backend tidak bisa mengetahui pilihan voter tanpa private key
    """
    __tablename__ = 'votes'

    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.Integer, db.ForeignKey('voters.id'), nullable=False)
    encrypted_vote = db.Column(db.JSON, nullable=False)  # Array of ciphertext strings
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Vote {self.id} by voter {self.voter_id}>'

    def to_dict(self):
        """Convert vote ke dictionary (untuk debugging, jangan expose di API publik)."""
        return {
            'id': self.id,
            'voter_id': self.voter_id,
            'encrypted_vote_length': len(self.encrypted_vote) if self.encrypted_vote else 0,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
