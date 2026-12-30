from app import db


class Candidate(db.Model):
    """Model untuk data kandidat."""
    __tablename__ = 'candidates'

    id = db.Column(db.Integer, primary_key=True)
    nama = db.Column(db.String(100), nullable=False)
    deskripsi = db.Column(db.Text, nullable=True)
    nomor_urut = db.Column(db.Integer, nullable=False, unique=True)
    foto = db.Column(db.Text, nullable=True)
    visi = db.Column(db.Text, nullable=True)
    misi = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            'id': self.id,
            'nama': self.nama,
            'deskripsi': self.deskripsi,
            'nomor_urut': self.nomor_urut,
            'foto': self.foto,
            'visi': self.visi,
            'misi': self.misi
        }
