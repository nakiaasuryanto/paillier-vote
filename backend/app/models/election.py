"""
Model ElectionKey untuk menyimpan keypair Paillier dan status election.

CATATAN KEAMANAN (PENTING untuk dokumentasi skripsi):

Di PoC ini, public key dan private key disimpan di tabel yang sama untuk
kemudahan demonstrasi. Ini TIDAK AMAN untuk sistem produksi.

Di sistem produksi, private key seharusnya:
1. Disimpan terpisah secara fisik dari server voting
2. Menggunakan threshold cryptography (split ke multiple trustees/election officials)
3. Disimpan di Hardware Security Module (HSM)
4. Hanya bisa diakses dengan multi-party authorization

Alasan desain PoC ini:
- Fokus pada demonstrasi alur kriptografi yang benar
- Kemudahan setup dan testing
- Scope terbatas untuk penelitian skripsi
"""

from datetime import datetime
from app import db


class ElectionKey(db.Model):
    """
    Model untuk menyimpan Paillier keypair dan status election.

    Attributes:
        id: Primary key
        public_key: Serialized Paillier public key (JSON string)
        private_key: Serialized Paillier private key (JSON string)
                     CATATAN: Di produksi, simpan terpisah!
        status: Status election ('setup', 'open', 'closed', 'tallied')
        tally_result: Hasil tally setelah decrypt (JSONB)
        created_at: Timestamp pembuatan key
        opened_at: Timestamp voting dibuka
        closed_at: Timestamp voting ditutup
        tallied_at: Timestamp hasil di-decrypt

    Status Flow:
        setup -> open -> closed -> tallied
    """
    __tablename__ = 'election_keys'

    id = db.Column(db.Integer, primary_key=True)
    public_key = db.Column(db.Text, nullable=True)
    private_key = db.Column(db.Text, nullable=True)  # Pisahkan di produksi!
    status = db.Column(db.String(20), default='setup', nullable=False)
    tally_result = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    opened_at = db.Column(db.DateTime, nullable=True)
    closed_at = db.Column(db.DateTime, nullable=True)
    tallied_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self):
        return f'<ElectionKey {self.id} status={self.status}>'

    def to_dict(self, include_private=False):
        """
        Convert election key ke dictionary.

        Args:
            include_private: Apakah menyertakan private key (default False)
        """
        result = {
            'id': self.id,
            'has_keys': self.public_key is not None,
            'status': self.status,
            'tally_result': self.tally_result,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'opened_at': self.opened_at.isoformat() if self.opened_at else None,
            'closed_at': self.closed_at.isoformat() if self.closed_at else None,
            'tallied_at': self.tallied_at.isoformat() if self.tallied_at else None
        }
        if include_private:
            result['has_private_key'] = self.private_key is not None
        return result
