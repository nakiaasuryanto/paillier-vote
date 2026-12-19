"""
Model Vote untuk menyimpan suara terenkripsi.

Spesifikasi Database:
- id: Primary Key
- encrypted_vote: Vektor cipherteks hasil enkripsi Paillier
  - Setiap komponen ke-j adalah enkripsi nilai 1 jika kandidat dengan nomor urut j dipilih
  - Komponen lainnya berisi enkripsi nilai 0
- created_at: Timestamp voting (tidak wajib di spec tapi berguna untuk audit)

PENTING: Tidak ada voter_id, candidate_id, NIK, atau informasi apapun yang
dapat menghubungkan suara dengan identitas pemilih maupun kandidat yang dipilih.

DESAIN KRIPTOGRAFI:
Setiap suara direpresentasikan sebagai vektor one-hot yang dienkripsi per elemen.
Contoh untuk 3 kandidat, voter memilih kandidat 2:
- Plaintext: [0, 1, 0]
- Encrypted: [E(0), E(1), E(0)]

Pendekatan ini dipilih karena:
1. Menghindari ambiguitas dari place-value encoding
2. Menghindari overflow pada jumlah suara besar atau kandidat banyak
3. Setiap kandidat punya "kolom" ciphertext sendiri yang di-tally terpisah
4. Pengelola database tidak dapat mengetahui pilihan individual pemilih
"""

from datetime import datetime
from app import db


class Vote(db.Model):
    """
    Model untuk menyimpan suara terenkripsi.

    Attributes:
        id: Primary key
        encrypted_vote: Array of ciphertexts (JSON), satu per kandidat
        created_at: Timestamp voting

    CATATAN:
    - encrypted_vote berisi list of strings, masing-masing adalah ciphertext
      Paillier yang sudah di-serialize
    - Urutan elemen sesuai dengan nomor_urut kandidat
    - Tidak ada referensi ke voter untuk menjaga anonimitas
    """
    __tablename__ = 'votes'

    id = db.Column(db.Integer, primary_key=True)
    # Tidak ada voter_id atau candidate_id (sesuai spesifikasi keamanan)
    encrypted_vote = db.Column(db.JSON, nullable=False)  # Array of ciphertext strings
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Vote {self.id}>'

    def to_dict(self):
        """Convert vote ke dictionary."""
        return {
            'id': self.id,
            'encrypted_vote': self.encrypted_vote,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
