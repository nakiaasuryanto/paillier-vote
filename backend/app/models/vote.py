from datetime import datetime
from app import db


class Vote(db.Model):
    """
    Model untuk menyimpan suara terenkripsi.

    encrypted_vote berisi vektor ciphertext Paillier (one-hot encoding).
    Tidak ada referensi ke voter untuk menjaga anonimitas.
    """
    __tablename__ = 'votes'

    id = db.Column(db.Integer, primary_key=True)
    encrypted_vote = db.Column(db.JSON, nullable=False)
    vote_code = db.Column(db.String(9), nullable=True)  # Format: XXXX-XXXX
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'encrypted_vote': self.encrypted_vote,
            'vote_code': self.vote_code,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
