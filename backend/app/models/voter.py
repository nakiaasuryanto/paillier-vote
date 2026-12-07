"""
Model Voter untuk menyimpan data pemilih.

CATATAN KEAMANAN (untuk PoC):
- Password disimpan dalam plaintext untuk kemudahan demonstrasi
- Di sistem produksi, WAJIB menggunakan password hashing (bcrypt/argon2)
- Autentikasi di PoC ini bersifat dummy, tidak untuk penggunaan nyata
"""

from datetime import datetime
from app import db


class Voter(db.Model):
    """
    Model untuk data pemilih.

    Attributes:
        id: Primary key
        nik: Nomor Induk Kependudukan (unique identifier)
        password: Password (plaintext untuk PoC, hash di produksi)
        has_voted: Flag apakah voter sudah memberikan suara
        created_at: Timestamp pendaftaran
    """
    __tablename__ = 'voters'

    id = db.Column(db.Integer, primary_key=True)
    nik = db.Column(db.String(20), unique=True, nullable=False, index=True)
    password = db.Column(db.String(100), nullable=False)  # Plaintext untuk PoC
    has_voted = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationship ke votes
    votes = db.relationship('Vote', backref='voter', lazy=True)

    def __repr__(self):
        return f'<Voter {self.nik}>'

    def to_dict(self):
        """Convert voter ke dictionary (tanpa password)."""
        return {
            'id': self.id,
            'nik': self.nik,
            'has_voted': self.has_voted,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
