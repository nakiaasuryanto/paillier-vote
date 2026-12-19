"""
Model Voter untuk menyimpan data pemilih.

Spesifikasi Database:
- id: Primary Key
- nik: Nomor Induk Kependudukan, UNIQUE
- password_hash: Password dalam bentuk hash (werkzeug security)
- has_voted: Boolean, default false
- created_at: Timestamp pendaftaran

Tidak ada Foreign Key ke tabel lain sesuai spesifikasi.
"""

from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from app import db


class Voter(db.Model):
    """
    Model untuk data pemilih.

    Attributes:
        id: Primary key
        nik: Nomor Induk Kependudukan (unique identifier)
        password_hash: Password dalam bentuk hash
        has_voted: Flag apakah voter sudah memberikan suara
        created_at: Timestamp pendaftaran
    """
    __tablename__ = 'voters'

    id = db.Column(db.Integer, primary_key=True)
    nik = db.Column(db.String(20), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    has_voted = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Tidak ada relationship ke votes (sesuai spesifikasi: no foreign keys)

    def __repr__(self):
        return f'<Voter {self.nik}>'

    def set_password(self, password):
        """Hash dan simpan password."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Verifikasi password terhadap hash."""
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        """Convert voter ke dictionary (tanpa password_hash)."""
        return {
            'id': self.id,
            'nik': self.nik,
            'has_voted': self.has_voted,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
