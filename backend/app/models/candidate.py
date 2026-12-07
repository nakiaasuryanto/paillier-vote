"""
Model Candidate untuk menyimpan data kandidat.
"""

from app import db


class Candidate(db.Model):
    """
    Model untuk data kandidat Pemira.

    Attributes:
        id: Primary key
        nama: Nama lengkap kandidat
        deskripsi: Deskripsi singkat/visi misi kandidat
        nomor_urut: Nomor urut kandidat di surat suara
    """
    __tablename__ = 'candidates'

    id = db.Column(db.Integer, primary_key=True)
    nama = db.Column(db.String(100), nullable=False)
    deskripsi = db.Column(db.Text, nullable=True)
    nomor_urut = db.Column(db.Integer, nullable=False, unique=True)
    foto = db.Column(db.Text, nullable=True)  # base64 encoded image

    def __repr__(self):
        return f'<Candidate {self.nomor_urut}: {self.nama}>'

    def to_dict(self):
        """Convert candidate ke dictionary."""
        return {
            'id': self.id,
            'nama': self.nama,
            'deskripsi': self.deskripsi,
            'nomor_urut': self.nomor_urut,
            'foto': self.foto
        }
